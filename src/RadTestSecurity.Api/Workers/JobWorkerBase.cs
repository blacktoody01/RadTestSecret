using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// Sinaliza que o próprio worker já reagendou o job (ex.: carga do mesmo alvo já em execução)
/// e que o JobWorkerBase não deve chamar ConcluirAsync nem contar como falha.
/// </summary>
public sealed class JobReagendadoException() : Exception("Job reagendado internamente.");

/// <summary>
/// Base dos workers com fila persistida. Cada worker só vê o próprio Tipo.
/// Concorrência é limitada por SemaphoreSlim — paralelismo sem estourar o alvo.
/// Ao parar o host, para de reservar e espera os jobs em voo terminarem (o lease
/// cobre o que sobrar e o reaper devolve à fila).
/// </summary>
public abstract class JobWorkerBase(IServiceScopeFactory aScopes, ILogger aLogger) : BackgroundService
{
    protected abstract TipoJob Tipo { get; }
    protected virtual int Concorrencia => 2;
    protected virtual TimeSpan IntervaloVazio => TimeSpan.FromSeconds(2);
    private static readonly TimeSpan IntervaloPulso = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Executa o job. Devolve o status final. Pode lançar: vira Falhar (retry).
    /// O token só dispara quando o usuário cancela (nunca na parada do host): o worker deve repassá-lo a toda
    /// requisição e deixar a exceção de cancelamento subir, sem gravar resultado nem status.
    /// </summary>
    protected abstract Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aScope, CancellationToken aCt);

    protected override async Task ExecuteAsync(CancellationToken aCt)
    {
        var nome = GetType().Name;
        using var vagas = new SemaphoreSlim(Concorrencia, Concorrencia);
        var emVoo = new List<Task>();

        while (!aCt.IsCancellationRequested)
        {
            JobReserva? job;
            try
            {
                await vagas.WaitAsync(aCt);
                using var escopoReserva = aScopes.CreateScope();
                job = await escopoReserva.ServiceProvider.GetRequiredService<IJobQueue>()
                    .ReservarAsync(Tipo, nome, aCt);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                vagas.Release();
                aLogger.LogError(ex, "{Worker}: falha ao reservar job.", nome);
                await Task.Delay(IntervaloVazio, aCt);
                continue;
            }

            if (job is null)
            {
                vagas.Release();
                await Task.Delay(IntervaloVazio, aCt);
                continue;
            }

            emVoo.Add(ProcessarAsync(job, vagas));
            emVoo.RemoveAll(t => t.IsCompleted);
        }

        await Task.WhenAll(emVoo);
    }

    private async Task ProcessarAsync(JobReserva aJob, SemaphoreSlim aVagas)
    {
        using var escopo = aScopes.CreateScope();
        var fila = escopo.ServiceProvider.GetRequiredService<IJobQueue>();
        var ct = CancellationToken.None; // o job em voo termina mesmo com o host parando
        var registro = escopo.ServiceProvider.GetRequiredService<CancelamentoRegistry>();
        using var cts = registro.Registrar(aJob);
        using var fimPulso = new CancellationTokenSource();
        var pulso = Task.CompletedTask;

        // Live Ops: marca o job corrente para logs e requisições HTTP serem atribuídos a ele.
        var bus = escopo.ServiceProvider.GetService<LiveOpsBus>();
        var vivo = bus is null ? null : await MontarJobVivoAsync(aJob, escopo.ServiceProvider);
        if (vivo is not null)
        {
            LiveOpsContexto.Atual = vivo;
            bus!.JobIniciado(vivo);
        }
        var final = "Falhou";
        string? erro = null;

        try
        {
            // Cancelado entre a reserva e aqui: não chega a tocar no alvo.
            if (!await fila.ManterReservaAsync(aJob, ct)) cts.Cancel();
            cts.Token.ThrowIfCancellationRequested();
            pulso = PulsarAsync(aJob, cts, fimPulso.Token);

            var status = await ExecutarAsync(aJob, escopo.ServiceProvider, cts.Token);
            if (cts.IsCancellationRequested) status = StatusJob.Cancelado;
            final = status.ToString();
            await fila.ConcluirAsync(aJob.Id, status, null, ct);
        }
        catch (JobReagendadoException)
        {
            // O worker já chamou IJobQueue.ReagendarAsync; nada a concluir aqui.
            final = "Reagendado";
        }
        catch (Exception ex) when (cts.IsCancellationRequested)
        {
            final = "Cancelado";
            aLogger.LogInformation("Job {Job} ({Tipo}) cancelado pelo usuário.", aJob.Id, aJob.Tipo);
            if (ex is not OperationCanceledException)
                aLogger.LogDebug(ex, "Job {Job}: exceção ao interromper.", aJob.Id);
            await fila.ConcluirAsync(aJob.Id, StatusJob.Cancelado, null, ct);
        }
        catch (Exception ex)
        {
            erro = ex.Message;
            aLogger.LogError(ex, "Job {Job} ({Tipo}) falhou na tentativa {Tentativa}.",
                             aJob.Id, aJob.Tipo, aJob.Tentativas);
            await fila.FalharAsync(aJob.Id, ex.Message, ct);
        }
        finally
        {
            fimPulso.Cancel();
            await pulso;
            registro.Remover(aJob.Id);
            if (vivo is not null)
            {
                bus!.JobFinalizado(vivo, final, erro);
                LiveOpsContexto.Atual = null;
            }
            aVagas.Release();
        }
    }

    /// <summary>Enquanto o job roda: renova o lease e percebe cancelamento feito por outra instância da API.</summary>
    private async Task PulsarAsync(JobReserva aJob, CancellationTokenSource aCts, CancellationToken aFim)
    {
        LiveOpsContexto.Atual = null;
        while (!aFim.IsCancellationRequested && !aCts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(IntervaloPulso, aFim);
                using var escopo = aScopes.CreateScope();
                if (!await escopo.ServiceProvider.GetRequiredService<IJobQueue>().ManterReservaAsync(aJob, aFim))
                    aCts.Cancel();
            }
            catch (Exception) when (aFim.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                aLogger.LogWarning(ex, "Job {Job}: não consegui renovar a reserva; tento de novo.", aJob.Id);
            }
        }
    }

    private async Task<JobVivo?> MontarJobVivoAsync(JobReserva aJob, IServiceProvider aScope)
    {
        string? nome = null, host = null, ambiente = null;
        try
        {
            if (aJob.AlvoId is int alvoId && aScope.GetService<IAlvoRepository>() is { } repo
                && await repo.BuscarPorIdAsync(alvoId) is { } alvo)
            {
                nome = alvo.Nome;
                ambiente = alvo.Ambiente;
                host = Uri.TryCreate(alvo.UrlBase, UriKind.Absolute, out var u) ? u.Host : alvo.UrlBase;
            }
        }
        catch (Exception ex)
        {
            aLogger.LogDebug(ex, "Live Ops: não leu o alvo do job {Job}.", aJob.Id);
        }
        return new JobVivo(aJob.Id, aJob.Tipo, aJob.AlvoId, nome, host, ambiente, GetType().Name, DateTime.UtcNow);
    }
}
