using Dapper;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>
/// D.3 contra SQL Server de verdade: a transação do RegistrarComEvidenciasAsync (TransactionScope com
/// conexões em sequência) grava tudo ou nada. Só roda com a variável RADTEST_SQL_INTEGRACAO apontando
/// para um banco descartável já migrado (ex.: o banco CI); sem ela o teste não faz nada.
/// </summary>
public class BlocoD3ArquivosSqlTests
{
    private static readonly string? Conexao = Environment.GetEnvironmentVariable("RADTEST_SQL_INTEGRACAO");

    [Fact]
    public async Task Grava_tudo_ou_nada_no_banco()
    {
        if (string.IsNullOrWhiteSpace(Conexao)) return;

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:DefaultConnection"] = Conexao,
            ["Fidelidade:Habilitado:Arquivos"] = "true",
        }).Build();

        await using var conn = new SqlConnection(Conexao);
        var codigo = "D3-" + Guid.NewGuid().ToString("N")[..8];
        var alvoId = await conn.ExecuteScalarAsync<int>("""
            INSERT INTO Alvo (Nome, CodigoInterno, UrlBase, Ambiente, Tipo, ConectorId)
            VALUES (@Codigo, @Codigo, 'http://d3.test/', 'Dev', 'Generico', (SELECT TOP 1 Id FROM Conector));
            SELECT CAST(SCOPE_IDENTITY() AS INT);
            """, new { Codigo = codigo });
        var runId = await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunVarredura (AlvoId, PoliticaId, PoliticaJson, IniciadoPorId)
            VALUES (@AlvoId, (SELECT TOP 1 Id FROM PoliticaVarredura), '{}', (SELECT TOP 1 Id FROM Usuario));
            SELECT CAST(SCOPE_IDENTITY() AS INT);
            """, new { AlvoId = alvoId });
        try
        {
            var servico = new AchadoService(new AchadoRepository(config), null!, null!, config);
            AchadoNovo Novo(string aChave, string aConfianca) =>
                new(alvoId, runId, "Arquivos", aChave, "Arquivo /.env acessível pelo navegador", "Critical", aConfianca);

            // Duas vezes o mesmo achado: uma linha, Ocorrencias = 2, seis evidências com papel.
            var id1 = await servico.RegistrarComEvidenciasAsync(Novo("SITE-ENV|http://d3.test/.env", "Confirmado"), "b", "c", "p", CancellationToken.None);
            var id2 = await servico.RegistrarComEvidenciasAsync(Novo("SITE-ENV|http://d3.test/.env", "Confirmado"), "b", "c", "p", CancellationToken.None);
            Assert.Equal(id1, id2);
            Assert.Equal(2, await conn.ExecuteScalarAsync<int>("SELECT Ocorrencias FROM Achado WHERE Id = @Id", new { Id = id1 }));
            var papeis = (await conn.QueryAsync<string>("SELECT Papel FROM Evidencia WHERE AchadoId = @Id ORDER BY Id", new { Id = id1 })).ToList();
            Assert.Equal(["Baseline", "Controle", "Prova", "Baseline", "Controle", "Prova"], papeis);

            // Suspeita: marca SemControle.
            var idS = await servico.RegistrarComEvidenciasAsync(Novo("SITE-BACKUP|http://d3.test/backup.zip", "Suspeita"), "b", "c", "p", CancellationToken.None);
            Assert.Equal("SemControle", await conn.ExecuteScalarAsync<string>("SELECT Situacao FROM Achado WHERE Id = @Id", new { Id = idS }));

            // Falha forçada na terceira evidência: nem o achado fica.
            var comFalha = new AchadoService(new FalhaNaTerceira(new AchadoRepository(config)), null!, null!, config);
            await Assert.ThrowsAsync<InvalidOperationException>(() => comFalha.RegistrarComEvidenciasAsync(
                Novo("SITE-DUMP|http://d3.test/dump.sql", "Confirmado"), "b", "c", "p", CancellationToken.None));
            Assert.Equal(0, await conn.ExecuteScalarAsync<int>(
                "SELECT COUNT(*) FROM Achado WHERE AlvoId = @AlvoId AND Chave LIKE 'SITE-DUMP%'", new { AlvoId = alvoId }));
        }
        finally
        {
            await conn.ExecuteAsync("""
                DELETE e FROM Evidencia e JOIN Achado a ON a.Id = e.AchadoId WHERE a.AlvoId = @AlvoId;
                DELETE FROM Achado WHERE AlvoId = @AlvoId;
                DELETE FROM RunVarredura WHERE Id = @RunId;
                DELETE FROM Alvo WHERE Id = @AlvoId;
                """, new { AlvoId = alvoId, RunId = runId });
        }
    }

    /// <summary>Repositório real que falha de propósito no terceiro INSERT de evidência.</summary>
    private sealed class FalhaNaTerceira(IAchadoRepository aReal) : IAchadoRepository
    {
        private int _evidencias;

        public Task RegistrarEvidenciaPapelAsync(int aAchadoId, string aConteudo, string aPapel, int? aRunId) =>
            ++_evidencias == 3
                ? throw new InvalidOperationException("falha forçada no INSERT da evidência")
                : aReal.RegistrarEvidenciaPapelAsync(aAchadoId, aConteudo, aPapel, aRunId);

        public Task<(int Id, string Status)> UpsertAsync(Achado aAchado) => aReal.UpsertAsync(aAchado);
        public Task AtualizarSituacaoAsync(int aAchadoId, string? aSituacao) => aReal.AtualizarSituacaoAsync(aAchadoId, aSituacao);
        public Task<Achado?> BuscarAsync(int aId) => aReal.BuscarAsync(aId);
        public Task<List<Achado>> ListarPorAlvoAsync(int aAlvoId, string? aStatus, string? aSeveridade, int aLimite = 500) => aReal.ListarPorAlvoAsync(aAlvoId, aStatus, aSeveridade, aLimite);
        public Task<Dictionary<string, int>> ContagemPorSeveridadeAsync(int aAlvoId) => aReal.ContagemPorSeveridadeAsync(aAlvoId);
        public Task<int> MarcarAusentesComoCorrigidosAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId) => aReal.MarcarAusentesComoCorrigidosAsync(aAlvoId, aEtapas, aRunId);
        public Task<bool> MudarStatusAsync(int aId, string aStatus, int aUsuarioId, string aMotivo) => aReal.MudarStatusAsync(aId, aStatus, aUsuarioId, aMotivo);
        public Task<HashSet<string>> ChavesFalsosPositivosAsync(int aAlvoId) => aReal.ChavesFalsosPositivosAsync(aAlvoId);
        public Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId) => aReal.EtapasComAchadoAbertoAsync(aAlvoId);
        public Task RegistrarEvidenciaAsync(int aAchadoId, string aConteudoMascarado, int? aRunId) => aReal.RegistrarEvidenciaAsync(aAchadoId, aConteudoMascarado, aRunId);
        public Task<List<(string ConteudoMascarado, string Hash, string? HashAnterior, DateTime CriadoEm)>> HistoricoEvidenciaAsync(int aAchadoId) => aReal.HistoricoEvidenciaAsync(aAchadoId);
    }
}
