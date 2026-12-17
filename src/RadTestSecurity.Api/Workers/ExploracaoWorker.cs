using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

public class ExploracaoWorker(
    IServiceScopeFactory aScopeFactory,
    ILogger<ExploracaoWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    private static readonly TimeSpan Limite = TimeSpan.FromMinutes(20);

    protected override TipoJob Tipo => TipoJob.Exploracao;
    protected override int Concorrencia => 2;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IExploracaoRepository>();
        var service = scope.ServiceProvider.GetRequiredService<IExploracaoService>();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(aCt);
        cts.CancelAfter(Limite);

        try
        {
            await service.ExecutarAsync(aRunId, cts.Token);
            aLogger.LogInformation("Exploração {Id} concluída.", aRunId);
        }
        catch (OperationCanceledException) when (aCt.IsCancellationRequested)
        {
            aLogger.LogWarning("Exploração {Id} interrompida no shutdown.", aRunId);
        }
        catch (OperationCanceledException)
        {
            await repo.ConcluirAsync(aRunId, "Erro", $"Tempo esgotado ({Limite.TotalMinutes:0} min).", 0, 0);
        }
        catch (Exception ex)
        {
            aLogger.LogError(ex, "Erro no ExploracaoWorker RunId={RunId}", aRunId);
            await repo.ConcluirAsync(aRunId, "Erro",
                ex is InvalidOperationException ? ex.Message : "Erro inesperado na exploração. Veja o log da API.", 0, 0);
        }
    }
}
