using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

public interface IAchadoRepository
{
    Task<(int Id, string Status)> UpsertAsync(Achado aAchado);
    Task<Achado?> BuscarAsync(int aId);
    Task<List<Achado>> ListarPorAlvoAsync(int aAlvoId, string? aStatus, string? aSeveridade, int aLimite = 500);
    Task<Dictionary<string, int>> ContagemPorSeveridadeAsync(int aAlvoId);
    Task<int> MarcarAusentesComoCorrigidosAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId);
    Task<bool> MudarStatusAsync(int aId, string aStatus, int aUsuarioId, string aMotivo);
    Task<HashSet<string>> ChavesFalsosPositivosAsync(int aAlvoId);
    Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId);

    /// <summary>Fase 7: histórico de evidência à prova de adulteração (cada item amarrado por hash no anterior).</summary>
    Task RegistrarEvidenciaAsync(int aAchadoId, string aConteudoMascarado, int? aRunId);
    /// <summary>Bloco D: evidência com papel (exige a migration 032). Só com Fidelidade:Achados.</summary>
    Task RegistrarEvidenciaPapelAsync(int aAchadoId, string aConteudo, string aPapel, int? aRunId);
    /// <summary>Bloco D: grava a marca de situação (exige a migration 031). Só com Fidelidade:Achados.</summary>
    Task AtualizarSituacaoAsync(int aAchadoId, string? aSituacao);
    Task<List<(string ConteudoMascarado, string Hash, string? HashAnterior, DateTime CriadoEm)>> HistoricoEvidenciaAsync(int aAchadoId);
}

public class AchadoRepository(IConfiguration aConfiguration) : IAchadoRepository
{
    private readonly string _connectionString = aConfiguration.GetConnectionString("DefaultConnection")!;
    private SqlConnection Conn() => new(_connectionString);

    /// <summary>
    /// Grava o achado: novo, ou atualiza o existente. Um achado que estava Corrigido e
    /// reaparece vira Reincidente. FalsoPositivo/Aceito são preservados (decisão humana
    /// não é sobrescrita pela máquina).
    /// </summary>
    public async Task<(int Id, string Status)> UpsertAsync(Achado aAchado)
    {
        using var conn = Conn();
        var linha = await conn.QuerySingleAsync<(int Id, string Status)>("""
            MERGE Achado WITH (HOLDLOCK) AS alvo
            USING (SELECT @AlvoId AS AlvoId, @Etapa AS Etapa, @Chave AS Chave) AS novo
               ON alvo.AlvoId = novo.AlvoId AND alvo.Etapa = novo.Etapa AND alvo.Chave = novo.Chave
            WHEN MATCHED THEN UPDATE SET
                Titulo      = @Titulo,
                Severidade  = @Severidade,
                Confianca   = @Confianca,
                Status      = CASE WHEN alvo.Status = 'Corrigido' THEN 'Reincidente' ELSE alvo.Status END,
                Cwe         = @Cwe,
                VetorCvss   = @VetorCvss,
                ScoreCvss   = @ScoreCvss,
                Evidencia   = COALESCE(@Evidencia, alvo.Evidencia),
                Remediacao  = COALESCE(@Remediacao, alvo.Remediacao),
                Referencias = COALESCE(@Referencias, alvo.Referencias),
                Ocorrencias = alvo.Ocorrencias + 1,
                UltimoRunId = @UltimoRunId,
                UltimaVez   = GETUTCDATE(),
                ResolvidoEm = CASE WHEN alvo.Status = 'Corrigido' THEN NULL ELSE alvo.ResolvidoEm END,
                MotivoStatus = CASE WHEN alvo.Status = 'Corrigido' THEN NULL ELSE alvo.MotivoStatus END
            WHEN NOT MATCHED THEN INSERT
                (AlvoId, Etapa, Chave, Titulo, Severidade, Confianca, Status, Cwe, VetorCvss,
                 ScoreCvss, Evidencia, Remediacao, Referencias, PrimeiroRunId, UltimoRunId)
                VALUES
                (@AlvoId, @Etapa, @Chave, @Titulo, @Severidade, @Confianca, 'Aberto', @Cwe, @VetorCvss,
                 @ScoreCvss, @Evidencia, @Remediacao, @Referencias, @UltimoRunId, @UltimoRunId)
            OUTPUT INSERTED.Id, INSERTED.Status;
            """, aAchado);
        return linha;
    }

    public async Task<Achado?> BuscarAsync(int aId)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<Achado>("SELECT * FROM Achado WHERE Id = @Id", new { Id = aId });
    }

    public async Task<List<Achado>> ListarPorAlvoAsync(int aAlvoId, string? aStatus, string? aSeveridade, int aLimite = 500)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<Achado>("""
            SELECT TOP (@Limite) * FROM Achado
            WHERE AlvoId = @AlvoId
              AND (@Status IS NULL OR Status = @Status)
              AND (@Severidade IS NULL OR Severidade = @Severidade)
            ORDER BY CASE Severidade WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2
                                     WHEN 'Low' THEN 3 ELSE 4 END, UltimaVez DESC
            """, new { AlvoId = aAlvoId, Status = aStatus, Severidade = aSeveridade, Limite = aLimite })).ToList();
    }

    public async Task<Dictionary<string, int>> ContagemPorSeveridadeAsync(int aAlvoId)
    {
        using var conn = Conn();
        var linhas = await conn.QueryAsync<(string Severidade, int Total)>("""
            SELECT Severidade, COUNT(*) FROM Achado
            WHERE AlvoId = @AlvoId AND Status IN ('Aberto','Reincidente')
            GROUP BY Severidade
            """, new { AlvoId = aAlvoId });
        return linhas.ToDictionary(l => l.Severidade, l => l.Total);
    }

    /// <summary>
    /// Fecha como Corrigido o achado que estava aberto e não apareceu nesta execução.
    /// Só considera as etapas que realmente rodaram — etapa pulada não "cura" nada.
    /// </summary>
    public async Task<int> MarcarAusentesComoCorrigidosAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId)
    {
        if (aEtapas.Count == 0) return 0;
        using var conn = Conn();
        return await conn.ExecuteAsync("""
            UPDATE Achado SET
                Status = 'Corrigido', ResolvidoEm = GETUTCDATE(), ResolvidoPorId = NULL,
                MotivoStatus = CONCAT('Não reapareceu na execução #', @RunId, '.')
            WHERE AlvoId = @AlvoId
              AND Etapa IN @Etapas
              AND Status IN ('Aberto','Reincidente')
              AND (UltimoRunId IS NULL OR UltimoRunId < @RunId)
            """, new { AlvoId = aAlvoId, Etapas = aEtapas.ToArray(), RunId = aRunId });
    }

    public async Task<bool> MudarStatusAsync(int aId, string aStatus, int aUsuarioId, string aMotivo)
    {
        using var conn = Conn();
        var fecha = aStatus is "Corrigido" or "FalsoPositivo";
        return await conn.ExecuteAsync("""
            UPDATE Achado SET
                Status = @Status, MotivoStatus = @Motivo,
                ResolvidoEm = CASE WHEN @Fecha = 1 THEN GETUTCDATE() ELSE NULL END,
                ResolvidoPorId = CASE WHEN @Fecha = 1 THEN @UsuarioId ELSE NULL END
            WHERE Id = @Id
            """, new { Id = aId, Status = aStatus, Motivo = aMotivo, UsuarioId = aUsuarioId, Fecha = fecha ? 1 : 0 }) > 0;
    }

    public async Task<HashSet<string>> ChavesFalsosPositivosAsync(int aAlvoId)
    {
        using var conn = Conn();
        var linhas = await conn.QueryAsync<(string Etapa, string Chave)>(
            "SELECT Etapa, Chave FROM Achado WHERE AlvoId = @AlvoId AND Status = 'FalsoPositivo'",
            new { AlvoId = aAlvoId });
        return linhas.Select(l => $"{l.Etapa}|{l.Chave}").ToHashSet();
    }

    public async Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<string>(
            "SELECT DISTINCT Etapa FROM Achado WHERE AlvoId = @AlvoId AND Status IN ('Aberto','Reincidente')",
            new { AlvoId = aAlvoId })).ToList();
    }

    /// <summary>
    /// Mascara o conteúdo (nunca grava segredo em claro) e encadeia pelo hash do item anterior
    /// dessa mesma AchadoId — qualquer edição de um item do meio quebra o hash de tudo que vem
    /// depois, então dá pra provar que a cadeia não foi adulterada.
    /// </summary>
    public async Task RegistrarEvidenciaAsync(int aAchadoId, string aConteudoMascarado, int? aRunId)
    {
        var conteudo = RadTestSecurity.Api.Services.SecretMasker.Mascarar(aConteudoMascarado);
        using var conn = Conn();
        var hashAnterior = await conn.ExecuteScalarAsync<string?>(
            "SELECT TOP 1 Hash FROM Evidencia WHERE AchadoId = @AchadoId ORDER BY Id DESC",
            new { AchadoId = aAchadoId });

        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes((hashAnterior ?? "") + conteudo))).ToLowerInvariant();

        await conn.ExecuteAsync("""
            INSERT INTO Evidencia (AchadoId, ConteudoMascarado, HashAnterior, Hash, RunId)
            VALUES (@AchadoId, @Conteudo, @HashAnterior, @Hash, @RunId)
            """, new { AchadoId = aAchadoId, Conteudo = conteudo, HashAnterior = hashAnterior, Hash = hash, RunId = aRunId });
    }

    public async Task RegistrarEvidenciaPapelAsync(int aAchadoId, string aConteudo, string aPapel, int? aRunId)
    {
        var conteudo = RadTestSecurity.Api.Services.SecretMasker.Mascarar(aConteudo);
        using var conn = Conn();
        var hashAnterior = await conn.ExecuteScalarAsync<string?>(
            "SELECT TOP 1 Hash FROM Evidencia WHERE AchadoId = @AchadoId ORDER BY Id DESC",
            new { AchadoId = aAchadoId });

        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes((hashAnterior ?? "") + conteudo))).ToLowerInvariant();

        await conn.ExecuteAsync("""
            INSERT INTO Evidencia (AchadoId, ConteudoMascarado, HashAnterior, Hash, RunId, Papel)
            VALUES (@AchadoId, @Conteudo, @HashAnterior, @Hash, @RunId, @Papel)
            """, new { AchadoId = aAchadoId, Conteudo = conteudo, HashAnterior = hashAnterior, Hash = hash, RunId = aRunId, Papel = aPapel });
    }

    public async Task AtualizarSituacaoAsync(int aAchadoId, string? aSituacao)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("UPDATE Achado SET Situacao = @Situacao WHERE Id = @Id", new { Id = aAchadoId, Situacao = aSituacao });
    }

    public async Task<List<(string ConteudoMascarado, string Hash, string? HashAnterior, DateTime CriadoEm)>> HistoricoEvidenciaAsync(int aAchadoId)
    {
        using var conn = Conn();
        var linhas = await conn.QueryAsync<(string ConteudoMascarado, string Hash, string? HashAnterior, DateTime CriadoEm)>(
            "SELECT ConteudoMascarado, Hash, HashAnterior, CriadoEm FROM Evidencia WHERE AchadoId = @AchadoId ORDER BY Id",
            new { AchadoId = aAchadoId });
        return linhas.ToList();
    }
}
