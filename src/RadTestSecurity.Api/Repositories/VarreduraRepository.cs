using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

// ============================================================
// VARREDURA PRÉ-PRODUÇÃO
// ============================================================

public interface IVarreduraRepository
{
    Task<List<PoliticaVarredura>> ListarPoliticasAsync();
    Task<PoliticaVarredura?> BuscarPoliticaAsync(int aId);
    Task<PoliticaVarredura?> BuscarPoliticaPadraoAsync();
    Task AtualizarPoliticaAsync(PoliticaVarredura aPolitica);

    Task<int> CriarAsync(RunVarredura aRun, IEnumerable<VarreduraEtapa> aEtapas);
    Task<RunVarredura?> BuscarAsync(int aId);
    Task<List<RunVarredura>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task<string?> StatusAsync(int aId);
    Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus, string? aEtapaAtual);
    Task AtualizarEtapaAsync(VarreduraEtapa aEtapa);
    Task ConcluirAsync(RunVarredura aRun);
    Task<bool> CancelarAsync(int aId);
    Task<string?> MotivosUltimaAprovadaAsync(int aAlvoId, int aExcetoId);

    Task<List<ExcecaoAchado>> ListarExcecoesAsync(int aAlvoId, bool aSoAtivas);
    Task<int> CriarExcecaoAsync(ExcecaoAchado aExcecao);
    Task<bool> RevogarExcecaoAsync(int aId, int aUsuarioId);

    Task<Dictionary<string, string>> MapaSeveridadeControlesAsync();
    Task<(string Status, int Progresso)?> StatusModuloAsync(string aTipo, int aRunId);
}

public class VarreduraRepository(IConfiguration aConfiguration) : IVarreduraRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    // ─── Política ───────────────────────────────────────────────

    public async Task<List<PoliticaVarredura>> ListarPoliticasAsync()
    {
        using var conn = Conn();
        return (await conn.QueryAsync<PoliticaVarredura>("SELECT * FROM PoliticaVarredura ORDER BY Id")).ToList();
    }

    public async Task<PoliticaVarredura?> BuscarPoliticaAsync(int aId)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<PoliticaVarredura>(
            "SELECT * FROM PoliticaVarredura WHERE Id = @Id", new { Id = aId });
    }

    public async Task<PoliticaVarredura?> BuscarPoliticaPadraoAsync()
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<PoliticaVarredura>(
            "SELECT TOP 1 * FROM PoliticaVarredura ORDER BY CASE WHEN Nome = N'Padrão' THEN 0 ELSE 1 END, Id");
    }

    public async Task AtualizarPoliticaAsync(PoliticaVarredura aPolitica)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE PoliticaVarredura SET
                ScoreMinimoCheckagem = @ScoreMinimoCheckagem, AltoBloqueia = @AltoBloqueia,
                MaxDastHigh = @MaxDastHigh, MaxTaxaErroCarga = @MaxTaxaErroCarga, MaxP95Ms = @MaxP95Ms,
                RodarRecon = @RodarRecon, RodarExploracao = @RodarExploracao,
                RodarArquivos = @RodarArquivos, RodarCheckagem = @RodarCheckagem, RodarValidacao = @RodarValidacao,
                RodarSqliLab = @RodarSqliLab, RodarDast = @RodarDast, RodarCarga = @RodarCarga,
                EtapaFalhaBloqueia = @EtapaFalhaBloqueia, PararNoPrimeiroBloqueio = @PararNoPrimeiroBloqueio,
                AlteradoEm = GETUTCDATE(), AlteradoPorId = @AlteradoPorId
            WHERE Id = @Id
            """, aPolitica);
    }

    // ─── Runs ───────────────────────────────────────────────────

    public async Task<int> CriarAsync(RunVarredura aRun, IEnumerable<VarreduraEtapa> aEtapas)
    {
        using var conn = Conn();
        await conn.OpenAsync();
        using var tx = conn.BeginTransaction();
        var id = await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunVarredura (AlvoId, PoliticaId, PoliticaJson, Versao, Origem, Perfil, Status, Progresso, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @PoliticaId, @PoliticaJson, @Versao, @Origem, @Perfil, 'Aguardando', 0, GETUTCDATE(), @IniciadoPorId)
            """, aRun, tx);
        foreach (var etapa in aEtapas)
        {
            etapa.RunVarreduraId = id;
            etapa.Id = await conn.ExecuteScalarAsync<int>("""
                INSERT INTO VarreduraEtapa (RunVarreduraId, Ordem, Tipo, RunId, Status, Resumo, IniciadoEm)
                OUTPUT INSERTED.Id
                VALUES (@RunVarreduraId, @Ordem, @Tipo, @RunId, @Status, @Resumo, @IniciadoEm)
                """, etapa, tx);
        }
        tx.Commit();
        return id;
    }

    public async Task<RunVarredura?> BuscarAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunVarredura>(
            "SELECT * FROM RunVarredura WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Etapas = (await conn.QueryAsync<VarreduraEtapa>(
                "SELECT * FROM VarreduraEtapa WHERE RunVarreduraId = @Id ORDER BY Ordem", new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunVarredura>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        // Histórico leve: sem a política copiada e sem os motivos
        var runs = (await conn.QueryAsync<RunVarredura>("""
            SELECT TOP (@Limite) Id, AlvoId, PoliticaId, Versao, Origem, Perfil, Status, Progresso, EtapaAtual,
                   Veredito, Bloqueios, Ressalvas, Aceitos, IniciadoEm, ConcluidoEm, IniciadoPorId
            FROM RunVarredura WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
        if (runs.Count == 0) return runs;

        var etapas = (await conn.QueryAsync<VarreduraEtapa>(
            "SELECT * FROM VarreduraEtapa WHERE RunVarreduraId IN @Ids ORDER BY Ordem",
            new { Ids = runs.Select(r => r.Id).ToArray() })).ToLookup(e => e.RunVarreduraId);
        foreach (var r in runs) r.Etapas = etapas[r.Id].ToList();
        return runs;
    }

    public async Task<string?> StatusAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<string?>("SELECT Status FROM RunVarredura WHERE Id = @Id", new { Id = aId });
    }

    public async Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus, string? aEtapaAtual)
    {
        using var conn = Conn();
        // Não sobrescreve um cancelamento feito pela tela
        await conn.ExecuteAsync("""
            UPDATE RunVarredura SET Progresso = @Progresso, Status = @Status, EtapaAtual = @EtapaAtual
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, new { Id = aId, Progresso = aProgresso, Status = aStatus, EtapaAtual = aEtapaAtual });
    }

    public async Task AtualizarEtapaAsync(VarreduraEtapa aEtapa)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE VarreduraEtapa SET RunId = @RunId, Status = @Status, Resumo = @Resumo,
                Bloqueios = @Bloqueios, Ressalvas = @Ressalvas, IniciadoEm = @IniciadoEm, ConcluidoEm = @ConcluidoEm
            WHERE Id = @Id
            """, aEtapa);
    }

    public async Task ConcluirAsync(RunVarredura aRun)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunVarredura SET
                Status = CASE WHEN Status = 'Cancelado' THEN 'Cancelado' ELSE @Status END,
                Progresso = 100, EtapaAtual = NULL,
                Veredito = @Veredito, Bloqueios = @Bloqueios, Ressalvas = @Ressalvas, Aceitos = @Aceitos,
                MotivosJson = @MotivosJson, ResumoNarrativa = @ResumoNarrativa, ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id
            """, aRun);
    }

    public async Task<bool> CancelarAsync(int aId)
    {
        using var conn = Conn();
        return await conn.ExecuteAsync("""
            UPDATE RunVarredura SET Status = 'Cancelado', ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status IN ('Aguardando','Rodando')
            """, new { Id = aId }) > 0;
    }

    public async Task<string?> MotivosUltimaAprovadaAsync(int aAlvoId, int aExcetoId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<string?>("""
            SELECT TOP 1 ISNULL(MotivosJson, '[]') FROM RunVarredura
            WHERE AlvoId = @AlvoId AND Id <> @ExcetoId AND Status = 'Concluido' AND Veredito IN ('Aprovado','Ressalvas')
            ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, ExcetoId = aExcetoId });
    }

    // ─── Exceções ───────────────────────────────────────────────

    public async Task<List<ExcecaoAchado>> ListarExcecoesAsync(int aAlvoId, bool aSoAtivas)
    {
        using var conn = Conn();
        var filtro = aSoAtivas ? "AND Ativa = 1" : "";
        return (await conn.QueryAsync<ExcecaoAchado>(
            $"SELECT * FROM ExcecaoAchado WHERE AlvoId = @AlvoId {filtro} ORDER BY Ativa DESC, CriadoEm DESC",
            new { AlvoId = aAlvoId })).ToList();
    }

    public async Task<int> CriarExcecaoAsync(ExcecaoAchado aExcecao)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO ExcecaoAchado (AlvoId, Etapa, Chave, Titulo, Justificativa, ValidaAte, Ativa, CriadoEm, CriadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @Etapa, @Chave, @Titulo, @Justificativa, @ValidaAte, 1, GETUTCDATE(), @CriadoPorId)
            """, aExcecao);
    }

    public async Task<bool> RevogarExcecaoAsync(int aId, int aUsuarioId)
    {
        using var conn = Conn();
        return await conn.ExecuteAsync("""
            UPDATE ExcecaoAchado SET Ativa = 0, RevogadoEm = GETUTCDATE(), RevogadoPorId = @UsuarioId
            WHERE Id = @Id AND Ativa = 1
            """, new { Id = aId, UsuarioId = aUsuarioId }) > 0;
    }

    // ─── Apoio ──────────────────────────────────────────────────

    private static readonly Dictionary<string, string> _tabelaModulo = new()
    {
        ["Recon"] = "RunRecon", ["Arquivos"] = "RunArquivos", ["Checkagem"] = "RunCheckagem", ["Validacao"] = "RunValidacao",
        ["SqliLab"] = "RunSqliLab", ["Dast"] = "RunDast", ["Exploracao"] = "RunExploracao", ["Carga"] = "RunCarga",
    };

    /// <summary>Consulta leve para acompanhar a run de um módulo sem carregar os resultados.</summary>
    public async Task<(string Status, int Progresso)?> StatusModuloAsync(string aTipo, int aRunId)
    {
        var tabela = _tabelaModulo[aTipo]; // nome vem do dicionário, nunca do usuário
        using var conn = Conn();
        var linha = await conn.QueryFirstOrDefaultAsync<(string Status, int Progresso)?>(
            $"SELECT Status, Progresso FROM {tabela} WHERE Id = @Id", new { Id = aRunId });
        return linha;
    }

    private static readonly string[] _ordemSeveridade = ["Critical", "High", "Medium", "Low", "Info"];

    /// <summary>Severidade de cada controle da checagem (a mais grave entre os playbooks).</summary>
    public async Task<Dictionary<string, string>> MapaSeveridadeControlesAsync()
    {
        using var conn = Conn();
        var linhas = await conn.QueryAsync<(string Codigo, string Severidade)>(
            "SELECT ControleCodigo, Severidade FROM PlaybookControle");
        return linhas
            .GroupBy(l => l.Codigo)
            .ToDictionary(g => g.Key, g => g
                .OrderBy(l => Array.IndexOf(_ordemSeveridade, l.Severidade) is var i and >= 0 ? i : 99)
                .First().Severidade);
    }
}
