using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// Fase 1: com a fila persistida em dbo.Job, um job "Rodando" cuja instância caiu não precisa
/// mais ser recolocado manualmente — o lease vence e esta classe (agora um reaper) devolve para
/// "Aguardando" a cada 60s, e o JobWorkerBase correspondente pega de novo sozinho.
///
/// O que ainda precisa de limpeza manual são Run* "Rodando" de antes desta migração (ou de
/// qualquer caminho que não passe pela fila): nenhum Job os rastreia, então ficariam "Rodando"
/// para sempre na tela. Esses continuam marcados como Erro uma vez, na subida.
/// </summary>
public class RecuperacaoFilasService(
    IConfiguration aConfiguration,
    IServiceScopeFactory aScopeFactory,
    ILogger<RecuperacaoFilasService> aLogger) : BackgroundService
{
    private const string MotivoInterrompido = "Interrompido: a API foi reiniciada enquanto esta execução rodava. Inicie de novo.";
    private static readonly TimeSpan IntervaloReaper = TimeSpan.FromSeconds(60);

    protected override async Task ExecuteAsync(CancellationToken aCt)
    {
        await MarcarOrfasComoErroAsync(aCt);

        while (!aCt.IsCancellationRequested)
        {
            try
            {
                using var scope = aScopeFactory.CreateScope();
                await scope.ServiceProvider.GetRequiredService<IJobQueue>().ReenfileirarVencidosAsync(aCt);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                aLogger.LogError(ex, "Reaper da fila falhou ao reenfileirar vencidos.");
            }

            try { await Task.Delay(IntervaloReaper, aCt); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>
    /// Só mexe em Run "Rodando" que NÃO tem Job 'Aguardando'/'Rodando' correspondente — ou seja,
    /// órfão de verdade. Um Run cujo Job ainda está ativo é recuperado pelo lease, não por aqui.
    /// </summary>
    private async Task MarcarOrfasComoErroAsync(CancellationToken aCt)
    {
        if (!aConfiguration.GetValue("Filas:RecuperarNaSubida", true))
        {
            aLogger.LogInformation("Recuperação de órfãs desligada (Filas:RecuperarNaSubida=false).");
            return;
        }

        try
        {
            await using var conn = new SqlConnection(aConfiguration.GetConnectionString("DefaultConnection"));
            await conn.OpenAsync(aCt);

            const string semJobAtivo = """
                AND NOT EXISTS (
                    SELECT 1 FROM dbo.Job j
                     WHERE j.RunId = r.Id AND j.Tipo = @Tipo AND j.Status IN ('Aguardando','Rodando')
                )
                """;

            var interrompidas = 0;
            interrompidas += await conn.ExecuteAsync($"""
                UPDATE r SET Status='Erro', ConcluidoEm=GETUTCDATE(), Observacoes=@M
                FROM RunCheckagem r WHERE Status='Rodando' {semJobAtivo}
                """, new { M = MotivoInterrompido, Tipo = "Check" });

            interrompidas += await conn.ExecuteAsync($"""
                UPDATE r SET Status='Erro', ConcluidoEm=GETUTCDATE()
                FROM RunDast r WHERE Status='Rodando' {semJobAtivo}
                """, new { M = MotivoInterrompido, Tipo = "Dast" });

            interrompidas += await conn.ExecuteAsync($"""
                UPDATE r SET Status='Erro', ConcluidoEm=GETUTCDATE(), MotivoAbort=@M
                FROM RunCarga r WHERE Status='Rodando' {semJobAtivo}
                """, new { M = MotivoInterrompido, Tipo = "Carga" });

            foreach (var (tabela, tipo) in new[]
                     {
                         ("RunValidacao", "Validacao"), ("RunSqliLab", "SqliLab"),
                         ("RunArquivos", "Arquivos"), ("RunVarredura", "Varredura"),
                     })
            {
                if (!await TabelaExisteAsync(conn, tabela)) continue;
                interrompidas += await conn.ExecuteAsync($"""
                    UPDATE r SET Status='Erro', ConcluidoEm=GETUTCDATE(), ResumoNarrativa=@M
                    FROM {tabela} r WHERE Status='Rodando' {semJobAtivo}
                    """, new { M = MotivoInterrompido, Tipo = tipo });
            }

            if (interrompidas > 0)
                aLogger.LogWarning(
                    "Recuperação na subida: {Interrompidas} execução(ões) órfã(s) (sem job na fila) marcadas como Erro.",
                    interrompidas);
        }
        catch (Exception ex)
        {
            // Não derruba a API: só avisa. O banco pode estar fora do ar na subida.
            aLogger.LogError(ex, "Não foi possível varrer execuções órfãs na subida da API.");
        }
    }

    private static Task<bool> TabelaExisteAsync(SqlConnection aConn, string aTabela) =>
        aConn.ExecuteScalarAsync<bool>("SELECT CASE WHEN OBJECT_ID(@T, 'U') IS NULL THEN 0 ELSE 1 END", new { T = aTabela });
}
