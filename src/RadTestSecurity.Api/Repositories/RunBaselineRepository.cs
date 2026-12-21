using Dapper;
using Microsoft.Data.SqlClient;

namespace RadTestSecurity.Api.Repositories;

/// <summary>Bloco A: guarda o baseline sondado em cada run (dbo.RunBaseline, migration 029).</summary>
public interface IRunBaselineRepository
{
    Task RegistrarAsync(long aRunId, string aCaminho, int aStatus, string aHashCorpo, int aTamanho, string? aContentType);
}

public class RunBaselineRepository(IConfiguration aConfiguration) : IRunBaselineRepository
{
    private readonly string _connectionString = aConfiguration.GetConnectionString("DefaultConnection")!;

    public async Task RegistrarAsync(long aRunId, string aCaminho, int aStatus, string aHashCorpo, int aTamanho, string? aContentType)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.ExecuteAsync("""
            IF NOT EXISTS (SELECT 1 FROM dbo.RunBaseline WHERE RunId = @RunId AND Caminho = @Caminho)
                INSERT INTO dbo.RunBaseline (RunId, Caminho, Status, HashCorpo, Tamanho, ContentType)
                VALUES (@RunId, @Caminho, @Status, @HashCorpo, @Tamanho, @ContentType);
            """,
            new
            {
                RunId = aRunId,
                Caminho = aCaminho.Length <= 80 ? aCaminho : aCaminho[..80],
                Status = aStatus,
                HashCorpo = aHashCorpo,
                Tamanho = aTamanho,
                ContentType = aContentType is { Length: > 150 } ? aContentType[..150] : aContentType,
            });
    }
}
