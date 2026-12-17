using System.Collections.Concurrent;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

/// <summary>Fila própria do recon. Uma execução por vez, com timeout e cancelamento.</summary>
public class ReconWorker(
    IServiceScopeFactory aScopeFactory,
    ILogger<ReconWorker> aLogger) : BackgroundService
{
    private static readonly TimeSpan Limite = TimeSpan.FromMinutes(25);
    private readonly ConcurrentQueue<int> _fila = new();

    public void Enqueue(int aRunId) => _fila.Enqueue(aRunId);

    protected override async Task ExecuteAsync(CancellationToken aStoppingToken)
    {
        while (!aStoppingToken.IsCancellationRequested)
        {
            if (_fila.TryDequeue(out var runId))
                await ProcessarAsync(runId, aStoppingToken);
            else
                await Task.Delay(500, aStoppingToken);
        }
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IReconRepository>();
        var service = scope.ServiceProvider.GetRequiredService<IReconService>();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(aCt);
        cts.CancelAfter(Limite);

        try
        {
            await service.ExecutarAsync(aRunId, cts.Token);
            aLogger.LogInformation("Recon {Id} concluído.", aRunId);
        }
        catch (OperationCanceledException) when (aCt.IsCancellationRequested)
        {
            aLogger.LogWarning("Recon {Id} interrompido no shutdown.", aRunId);
        }
        catch (OperationCanceledException)
        {
            await repo.ConcluirAsync(aRunId, "Erro", $"Tempo esgotado ({Limite.TotalMinutes:0} min).", 0);
        }
        catch (Exception ex)
        {
            aLogger.LogError(ex, "Erro no ReconWorker RunId={RunId}", aRunId);
            await repo.ConcluirAsync(aRunId, "Erro",
                ex is InvalidOperationException ? ex.Message : "Erro inesperado no recon. Veja o log da API.", 0);
        }
    }
}
