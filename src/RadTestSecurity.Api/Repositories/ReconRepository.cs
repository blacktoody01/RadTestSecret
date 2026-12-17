using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

public interface IReconRepository
{
    Task<int> CriarAsync(RunRecon aRun);
    Task<RunRecon?> BuscarAsync(int aId);
    Task<List<RunRecon>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task<string?> StatusAsync(int aId);
    Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus);
    Task<RunRecon?> CabeceiraAsync(int aId);
    Task<int> AdicionarItensAsync(int aRunId, IEnumerable<ReconItem> aItens);
    Task ConcluirAsync(int aId, string aStatus, string aResumo, int aTotal);
    Task<bool> CancelarAsync(int aId);
}

public class ReconRepository(IConfiguration aConfiguration) : IReconRepository
{
    private readonly string _connectionString = aConfiguration.GetConnectionString("DefaultConnection")!;
    private SqlConnection Conn() => new(_connectionString);

    public async Task<int> CriarAsync(RunRecon aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunRecon (AlvoId, Profundidade, Status, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @Profundidade, 'Aguardando', GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunRecon?> BuscarAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunRecon>("SELECT * FROM RunRecon WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Itens = (await conn.QueryAsync<ReconItem>(
                "SELECT * FROM ReconItem WHERE RunReconId = @Id ORDER BY CASE Severidade " +
                "WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, Id",
                new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunRecon>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<RunRecon>("""
            SELECT TOP (@Limite) Id, AlvoId, Profundidade, Status, Progresso, HostPrincipal, IpPrincipal,
                   TotalItens, IniciadoEm, ConcluidoEm
            FROM RunRecon WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task<string?> StatusAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<string?>("SELECT Status FROM RunRecon WHERE Id = @Id", new { Id = aId });
    }

    public async Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunRecon SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task<RunRecon?> CabeceiraAsync(int aId)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<RunRecon>(
            "SELECT Id, AlvoId, Profundidade, Status, HostPrincipal, IpPrincipal FROM RunRecon WHERE Id = @Id",
            new { Id = aId });
    }

    public async Task<int> AdicionarItensAsync(int aRunId, IEnumerable<ReconItem> aItens)
    {
        var lista = aItens.ToList();
        if (lista.Count == 0) return 0;
        using var conn = Conn();
        await conn.OpenAsync();
        using var tx = conn.BeginTransaction();
        foreach (var item in lista)
        {
            item.RunReconId = aRunId;
            // Respeita o tamanho das colunas: um TXT de SPF longo não pode derrubar o recon inteiro.
            item.Chave = Cortar(item.Chave, 512)!;
            item.Valor = Cortar(item.Valor, 1024);
            item.Detalhe = Cortar(item.Detalhe, 2048);
            item.Evidencia = Cortar(item.Evidencia, 2048);
            await conn.ExecuteAsync("""
                INSERT INTO ReconItem (RunReconId, Tipo, Chave, Valor, Detalhe, Severidade, Evidencia)
                VALUES (@RunReconId, @Tipo, @Chave, @Valor, @Detalhe, @Severidade, @Evidencia)
                """, item, tx);
        }
        tx.Commit();
        return lista.Count;
    }

    private static string? Cortar(string? aTexto, int aMax) =>
        aTexto == null || aTexto.Length <= aMax ? aTexto : aTexto[..aMax];

    public async Task ConcluirAsync(int aId, string aStatus, string aResumo, int aTotal)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunRecon SET Status = CASE WHEN Status = 'Cancelado' THEN 'Cancelado' ELSE @Status END,
                Progresso = 100, ResumoNarrativa = @Resumo, TotalItens = @Total, ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id
            """, new { Id = aId, Status = aStatus, Resumo = aResumo, Total = aTotal });
    }

    public async Task<bool> CancelarAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteAsync("""
            UPDATE RunRecon SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status IN ('Aguardando','Rodando')
            """, new { Id = aId }) > 0;
    }
}
