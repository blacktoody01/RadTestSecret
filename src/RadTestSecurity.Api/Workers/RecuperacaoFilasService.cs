using System.Text.Json;
using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// As filas dos workers ficam só na memória. Ao subir a API:
/// - runs que estavam "Rodando" foram interrompidas no meio → viram "Erro" com o motivo;
/// - runs que estavam "Aguardando" nunca começaram → voltam para a fila.
/// </summary>
public class RecuperacaoFilasService(
    IConfiguration aConfiguration,
    IServiceScopeFactory aScopeFactory,
    ILogger<RecuperacaoFilasService> aLogger) : IHostedService
{
    private const string MotivoInterrompido = "Interrompido: a API foi reiniciada enquanto esta execução rodava. Inicie de novo.";

    public async Task StartAsync(CancellationToken aCt)
    {
        // Desligue (Filas:RecuperarNaSubida=false) numa segunda instância apontando para o mesmo banco,
        // senão ela marca como Erro o que a primeira está rodando e processa a mesma fila em dobro.
        if (!aConfiguration.GetValue("Filas:RecuperarNaSubida", true))
        {
            aLogger.LogInformation("Recuperação de filas desligada (Filas:RecuperarNaSubida=false).");
            return;
        }

        try
        {
            await using var conn = new SqlConnection(aConfiguration.GetConnectionString("DefaultConnection"));
            await conn.OpenAsync(aCt);

            // 1) Interrompidas → Erro
            var interrompidas = 0;
            interrompidas += await conn.ExecuteAsync(
                "UPDATE RunCheckagem SET Status='Erro', ConcluidoEm=GETUTCDATE(), Observacoes=@M WHERE Status='Rodando'",
                new { M = MotivoInterrompido });
            interrompidas += await conn.ExecuteAsync(
                "UPDATE RunDast SET Status='Erro', ConcluidoEm=GETUTCDATE() WHERE Status='Rodando'");
            interrompidas += await conn.ExecuteAsync(
                "UPDATE RunCarga SET Status='Erro', ConcluidoEm=GETUTCDATE(), MotivoAbort=@M WHERE Status='Rodando'",
                new { M = MotivoInterrompido });
            foreach (var tabela in new[] { "RunValidacao", "RunSqliLab", "RunArquivos", "RunVarredura" })
            {
                if (!await TabelaExisteAsync(conn, tabela)) continue;
                interrompidas += await conn.ExecuteAsync(
                    $"UPDATE {tabela} SET Status='Erro', ConcluidoEm=GETUTCDATE(), ResumoNarrativa=@M WHERE Status='Rodando'",
                    new { M = MotivoInterrompido });
            }

            // 2) Aguardando → volta para a fila
            using var scope = aScopeFactory.CreateScope();
            var fila = scope.ServiceProvider.GetRequiredService<IJobQueueService>();
            var reenfileiradas = 0;

            foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunCheckagem WHERE Status='Aguardando' ORDER BY Id"))
            { fila.EnqueueCheckagem(id); reenfileiradas++; }

            foreach (var (id, vetoresJson) in await conn.QueryAsync<(int, string?)>(
                         "SELECT Id, VetoresSolicitados FROM RunDast WHERE Status='Aguardando' ORDER BY Id"))
            {
                var vetores = string.IsNullOrWhiteSpace(vetoresJson)
                    ? []
                    : JsonSerializer.Deserialize<List<string>>(vetoresJson) ?? [];
                fila.EnqueueDast(id, vetores, "Recuperado");
                reenfileiradas++;
            }

            foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunCarga WHERE Status='Aguardando' ORDER BY Id"))
            { fila.EnqueueCarga(id); reenfileiradas++; }

            if (await TabelaExisteAsync(conn, "RunValidacao"))
                foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunValidacao WHERE Status='Aguardando' ORDER BY Id"))
                { fila.EnqueueValidacao(id); reenfileiradas++; }

            if (await TabelaExisteAsync(conn, "RunSqliLab"))
                foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunSqliLab WHERE Status='Aguardando' ORDER BY Id"))
                { fila.EnqueueSqliLab(id); reenfileiradas++; }

            if (await TabelaExisteAsync(conn, "RunArquivos"))
                foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunArquivos WHERE Status='Aguardando' ORDER BY Id"))
                { fila.EnqueueArquivos(id); reenfileiradas++; }

            if (await TabelaExisteAsync(conn, "RunVarredura"))
                foreach (var id in await conn.QueryAsync<int>("SELECT Id FROM RunVarredura WHERE Status='Aguardando' ORDER BY Id"))
                { fila.EnqueueVarredura(id); reenfileiradas++; }

            if (interrompidas > 0 || reenfileiradas > 0)
                aLogger.LogWarning(
                    "Recuperação de filas: {Interrompidas} execução(ões) interrompidas marcadas como Erro, {Reenfileiradas} recolocadas na fila.",
                    interrompidas, reenfileiradas);
        }
        catch (Exception ex)
        {
            // Não derruba a API: só avisa. O banco pode estar fora do ar na subida.
            aLogger.LogError(ex, "Não foi possível recuperar as filas na subida da API.");
        }
    }

    public Task StopAsync(CancellationToken aCt) => Task.CompletedTask;

    private static Task<bool> TabelaExisteAsync(SqlConnection aConn, string aTabela) =>
        aConn.ExecuteScalarAsync<bool>("SELECT CASE WHEN OBJECT_ID(@T, 'U') IS NULL THEN 0 ELSE 1 END", new { T = aTabela });
}
