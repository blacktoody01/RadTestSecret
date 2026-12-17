using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

public interface IExploracaoRepository
{
    Task<int> CriarAsync(RunExploracao aRun);
    Task<RunExploracao?> BuscarAsync(int aId);
    Task<List<RunExploracao>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task<string?> StatusAsync(int aId);
    Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus);
    Task<int> AdicionarPassosAsync(int aRunId, IEnumerable<ExploracaoPasso> aPassos);
    Task ConcluirAsync(int aId, string aStatus, string aResumo, int aTotal, int aSucesso);
    Task<bool> CancelarAsync(int aId);
}

public class ExploracaoRepository(IConfiguration aConfiguration) : IExploracaoRepository
{
    private readonly string _connectionString = aConfiguration.GetConnectionString("DefaultConnection")!;
    private SqlConnection Conn() => new(_connectionString);

    public async Task<int> CriarAsync(RunExploracao aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunExploracao (AlvoId, Status, CadeiasJson, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, 'Aguardando', @CadeiasJson, GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunExploracao?> BuscarAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunExploracao>(
            "SELECT * FROM RunExploracao WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Passos = (await conn.QueryAsync<ExploracaoPasso>(
                "SELECT * FROM ExploracaoPasso WHERE RunExploracaoId = @Id ORDER BY Cadeia, Ordem",
                new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunExploracao>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<RunExploracao>("""
            SELECT TOP (@Limite) Id, AlvoId, Status, Progresso, TotalPassos, Sucesso, IniciadoEm, ConcluidoEm
            FROM RunExploracao WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task<string?> StatusAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<string?>("SELECT Status FROM RunExploracao WHERE Id = @Id", new { Id = aId });
    }

    public async Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunExploracao SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task<int> AdicionarPassosAsync(int aRunId, IEnumerable<ExploracaoPasso> aPassos)
    {
        var lista = aPassos.ToList();
        if (lista.Count == 0) return 0;
        using var conn = Conn();
        await conn.OpenAsync();
        using var tx = conn.BeginTransaction();
        foreach (var passo in lista)
        {
            passo.RunExploracaoId = aRunId;
            await conn.ExecuteAsync("""
                INSERT INTO ExploracaoPasso (RunExploracaoId, Cadeia, Ordem, Descricao, Sucesso, StatusHttp, Evidencia, Impacto)
                VALUES (@RunExploracaoId, @Cadeia, @Ordem, @Descricao, @Sucesso, @StatusHttp, @Evidencia, @Impacto)
                """, passo, tx);
        }
        tx.Commit();
        return lista.Count;
    }

    public async Task ConcluirAsync(int aId, string aStatus, string aResumo, int aTotal, int aSucesso)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunExploracao SET Status = CASE WHEN Status = 'Cancelado' THEN 'Cancelado' ELSE @Status END,
                Progresso = 100, ResumoNarrativa = @Resumo, TotalPassos = @Total, Sucesso = @Sucesso,
                ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id
            """, new { Id = aId, Status = aStatus, Resumo = aResumo, Total = aTotal, Sucesso = aSucesso });
    }

    public async Task<bool> CancelarAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteAsync("""
            UPDATE RunExploracao SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status IN ('Aguardando','Rodando')
            """, new { Id = aId }) > 0;
    }
}
