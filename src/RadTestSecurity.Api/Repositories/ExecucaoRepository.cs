using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

/// <summary>Operações que valem para a execução (Run*) de qualquer módulo: cancelar e apagar tudo.</summary>
public interface IExecucaoRepository
{
    /// <summary>Marca a execução como Cancelado. false = não existe ou já tinha terminado.</summary>
    Task<bool> CancelarRunAsync(TipoJob aTipo, long aRunId);
    /// <summary>Módulos que a varredura disparou, inclusive os que passaram do tempo e seguem rodando.</summary>
    Task<List<(string Tipo, int RunId)>> EtapasDisparadasAsync(int aRunVarreduraId);
    Task CancelarEtapasAsync(int aRunVarreduraId);
    /// <summary>Cancela tudo o que está na fila ou rodando. Devolve as execuções de Arquivos canceladas (têm .zip no disco).</summary>
    Task<List<int>> CancelarTudoAsync();
    /// <summary>
    /// Apaga os registros de teste de todos os módulos numa transação. Devolve linhas apagadas por tabela.
    /// Lança InvalidOperationException, sem apagar nada, se um teste começou a rodar depois do cancelamento.
    /// </summary>
    Task<Dictionary<string, int>> ApagarTudoAsync();
}

public sealed class ExecucaoRepository(IConfiguration aConfig) : IExecucaoRepository
{
    private readonly string _cs = aConfig.GetConnectionString("DefaultConnection")!;
    private SqlConnection Conn() => new(_cs);

    /// <summary>Tabela da execução de cada tipo de job. O nome nunca vem do usuário.</summary>
    public static string Tabela(TipoJob aTipo) => aTipo switch
    {
        TipoJob.Check => "RunCheckagem",
        TipoJob.Dast => "RunDast",
        TipoJob.Carga => "RunCarga",
        TipoJob.Validacao => "RunValidacao",
        TipoJob.SqliLab => "RunSqliLab",
        TipoJob.Arquivos => "RunArquivos",
        TipoJob.Varredura => "RunVarredura",
        TipoJob.Recon => "RunRecon",
        TipoJob.Exploracao => "RunExploracao",
        _ => throw new ArgumentOutOfRangeException(nameof(aTipo)),
    };

    /// <summary>
    /// Tabelas com registros de teste, filhas antes das mães. Ficam de fora de propósito: Alvo, AlvoRota e demais
    /// cadastros do alvo, exceções aceitas (ExcecaoAchado), políticas, playbooks, configurações, usuários e o AuditLog.
    /// </summary>
    public static readonly IReadOnlyList<string> TabelasDeTeste =
    [
        "Evidencia", "Achado",
        "ResultadoControle", "RunCheckagem",
        "AlertaDast", "RunDast",
        "AmostraLatencia", "RunCarga",
        "ResultadoValidacao", "RunValidacao",
        "ResultadoSqliLab", "RunSqliLab",
        "AchadoArquivo", "RunArquivos",
        "ReconItem", "RunRecon",
        "ExploracaoPasso", "RunExploracao",
        "VarreduraEtapa", "RunVarredura",
        "RunMetadados", "RunBaseline",
        "Job",
    ];

    public async Task<bool> CancelarRunAsync(TipoJob aTipo, long aRunId)
    {
        await using var conn = Conn();
        return await conn.ExecuteAsync($"""
            UPDATE dbo.{Tabela(aTipo)} SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status IN ('Aguardando','Rodando')
            """, new { Id = aRunId }) > 0;
    }

    public async Task<List<(string Tipo, int RunId)>> EtapasDisparadasAsync(int aRunVarreduraId)
    {
        await using var conn = Conn();
        return (await conn.QueryAsync<(string, int)>("""
            SELECT Tipo, RunId FROM dbo.VarreduraEtapa
            WHERE RunVarreduraId = @Id AND RunId IS NOT NULL
            """, new { Id = aRunVarreduraId })).ToList();
    }

    public async Task CancelarEtapasAsync(int aRunVarreduraId)
    {
        await using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE dbo.VarreduraEtapa SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE(),
                Resumo = CASE WHEN Status = 'Rodando' THEN N'Varredura cancelada.' ELSE N'Não rodou: varredura cancelada.' END
            WHERE RunVarreduraId = @Id AND Status IN ('Pendente','Rodando');
            UPDATE dbo.RunVarredura SET ResumoNarrativa = N'Varredura cancelada antes do fim. Sem veredito.', EtapaAtual = NULL
            WHERE Id = @Id AND Status = 'Cancelado';
            """, new { Id = aRunVarreduraId });
    }

    public async Task<List<int>> CancelarTudoAsync()
    {
        await using var conn = Conn();
        var arquivos = (await conn.QueryAsync<int>("""
            SELECT Id FROM dbo.RunArquivos WHERE Status IN ('Aguardando','Rodando')
            """)).ToList();
        // Módulo de migration ainda não aplicada neste banco: não há o que cancelar.
        var runs = string.Join("\n", Enum.GetValues<TipoJob>().Select(t =>
            $"IF OBJECT_ID('dbo.{Tabela(t)}', 'U') IS NOT NULL UPDATE dbo.{Tabela(t)} SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE() WHERE Status IN ('Aguardando','Rodando');"));
        await conn.ExecuteAsync(runs + """

            UPDATE dbo.Job SET Status = 'Cancelado', ConcluidoEm = SYSUTCDATETIME(), LeaseAte = NULL
            WHERE Status IN ('Aguardando','Rodando');
            """);
        return arquivos;
    }

    public async Task<Dictionary<string, int>> ApagarTudoAsync()
    {
        await using var conn = Conn();
        await conn.OpenAsync();
        await using var tx = await conn.BeginTransactionAsync();
        // Trava a fila até o commit: nenhum worker reserva job no meio da limpeza.
        var rodando = await conn.ExecuteScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.Job WITH (TABLOCKX, HOLDLOCK) WHERE Status = 'Rodando'", transaction: tx);
        if (rodando > 0)
            throw new InvalidOperationException("Um teste foi iniciado durante o reset. Nada foi apagado; tente de novo.");

        var apagados = new Dictionary<string, int>();
        foreach (var tabela in TabelasDeTeste)
        {
            // Tabela de migration ainda não aplicada neste banco: não há o que limpar.
            if (await conn.ExecuteScalarAsync<int?>("SELECT OBJECT_ID(@T, 'U')", new { T = "dbo." + tabela }, tx) is null) continue;
            apagados[tabela] = await conn.ExecuteAsync($"DELETE FROM dbo.{tabela}", transaction: tx, commandTimeout: 600);
        }
        await tx.CommitAsync();
        return apagados;
    }
}
