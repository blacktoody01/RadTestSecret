using System.Collections.Concurrent;
using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Jobs em execução nesta instância, cada um com o seu token de cancelamento. O JobWorkerBase registra
/// ao começar; cancelar aqui interrompe na hora as requisições em voo contra o alvo.
/// </summary>
public sealed class CancelamentoRegistry
{
    private readonly ConcurrentDictionary<long, (TipoJob Tipo, long? RunId, CancellationTokenSource Cts)> _ativos = new();

    public int Ativos => _ativos.Count;

    public CancellationTokenSource Registrar(JobReserva aJob)
    {
        var cts = new CancellationTokenSource();
        _ativos[aJob.Id] = (aJob.Tipo, aJob.RunId, cts);
        return cts;
    }

    public void Remover(long aJobId) => _ativos.TryRemove(aJobId, out _);

    public void Cancelar(TipoJob aTipo, long aRunId) => CancelarOnde(a => a.Tipo == aTipo && a.RunId == aRunId);
    public void CancelarTodos() => CancelarOnde(_ => true);

    private void CancelarOnde(Func<(TipoJob Tipo, long? RunId, CancellationTokenSource Cts), bool> aFiltro)
    {
        foreach (var a in _ativos.Values.Where(aFiltro))
        {
            try { a.Cts.Cancel(); }
            catch (ObjectDisposedException) { /* terminou neste instante */ }
        }
    }
}

public interface ICancelamentoService
{
    /// <summary>Cancela a execução (na fila ou rodando). false = não existe ou já tinha terminado.</summary>
    Task<bool> CancelarAsync(TipoJob aTipo, int aRunId, int aUsuarioId);
}

/// <summary>
/// Cancelamento único de todos os módulos: marca a execução como Cancelado (status final, nenhum worker
/// sobrescreve), tira o job da fila e corta o token do que está rodando. Se quem roda é outra instância da
/// API, o JobWorkerBase dela percebe pelo banco em cerca de 2 segundos.
/// </summary>
public class CancelamentoService(
    IExecucaoRepository aRepo,
    IJobQueue aFila,
    IAuditRepository aAuditRepo,
    CancelamentoRegistry aRegistro,
    ILogger<CancelamentoService> aLogger) : ICancelamentoService
{
    /// <summary>Nome da etapa da varredura → tipo do job. Só "Checkagem" tem nome diferente.</summary>
    public static TipoJob TipoDaEtapa(string aEtapa) =>
        aEtapa == "Checkagem" ? TipoJob.Check : Enum.Parse<TipoJob>(aEtapa);

    public async Task<bool> CancelarAsync(TipoJob aTipo, int aRunId, int aUsuarioId)
    {
        var ok = await aRepo.CancelarRunAsync(aTipo, aRunId);
        if (!ok) return false;

        await aFila.CancelarPorRunAsync(aTipo, aRunId, CancellationToken.None);
        aRegistro.Cancelar(aTipo, aRunId);

        if (aTipo == TipoJob.Varredura)
        {
            // O módulo que a varredura disparou é um job separado: precisa parar junto.
            foreach (var (etapa, runModulo) in await aRepo.EtapasDisparadasAsync(aRunId))
                await CancelarAsync(TipoDaEtapa(etapa), runModulo, aUsuarioId);
            await aRepo.CancelarEtapasAsync(aRunId);
        }
        if (aTipo == TipoJob.Arquivos) ApagarZip(aRunId, aLogger);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId, Acao = $"Cancelar{aTipo}", RunId = aRunId, RunTipo = aTipo.ToString(),
        });
        return true;
    }

    /// <summary>Execução cancelada ainda na fila nunca chega ao worker, que é quem apaga o .zip enviado.</summary>
    internal static void ApagarZip(int aRunId, ILogger aLogger)
    {
        try { File.Delete(ArquivosService.CaminhoZip(aRunId)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            aLogger.LogDebug(ex, "O .zip da execução {Id} está em uso; o worker apaga ao parar.", aRunId);
        }
    }
}

public interface IResetTestesService
{
    /// <summary>Para o que está rodando e apaga os registros de teste de todos os módulos.</summary>
    Task<Dictionary<string, int>> ResetarAsync(int aUsuarioId, CancellationToken aCt);
}

public class ResetTestesService(
    IExecucaoRepository aRepo,
    IAuditRepository aAuditRepo,
    CancelamentoRegistry aRegistro,
    LiveOpsBus aBus,
    ILogger<ResetTestesService> aLogger) : IResetTestesService
{
    public static TimeSpan EsperaParada { get; set; } = TimeSpan.FromSeconds(45);

    public async Task<Dictionary<string, int>> ResetarAsync(int aUsuarioId, CancellationToken aCt)
    {
        var arquivos = await aRepo.CancelarTudoAsync();
        aRegistro.CancelarTodos();

        // Só apaga depois que os workers soltaram os registros; senão eles gravariam em execução apagada.
        var limite = DateTime.UtcNow + EsperaParada;
        while (aRegistro.Ativos > 0)
        {
            if (DateTime.UtcNow >= limite)
                throw new InvalidOperationException(
                    "Os testes em andamento foram cancelados, mas ainda há um terminando de parar. Nada foi apagado; tente de novo em instantes.");
            await Task.Delay(250, aCt);
        }

        var apagados = await aRepo.ApagarTudoAsync();
        arquivos.ForEach(id => CancelamentoService.ApagarZip(id, aLogger));
        aBus.Limpar();
        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId, Acao = "ResetarTestes", Detalhes = JsonSerializer.Serialize(apagados),
        });
        return apagados;
    }
}
