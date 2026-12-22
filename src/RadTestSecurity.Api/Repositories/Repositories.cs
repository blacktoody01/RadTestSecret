using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

// ============================================================
// INTERFACES
// ============================================================

public interface IUsuarioRepository
{
    Task<Usuario?> BuscarPorEmailAsync(string aEmail);
    Task<Usuario?> BuscarPorIdAsync(int aId);
    Task<int> CriarAsync(Usuario aUsuario);

    /// <summary>Fase 4: lockout progressivo. Zera as tentativas em qualquer login bem-sucedido.</summary>
    Task RegistrarLoginFalhoAsync(int aUsuarioId, DateTime? aBloqueadoAte);
    Task RegistrarLoginOkAsync(int aUsuarioId);

    /// <summary>Fase 4: revogação de JWT — trocar a senha ou "sair de todos" incrementa.</summary>
    Task<int> IncrementarTokenVersionAsync(int aUsuarioId);
    Task<int?> ObterTokenVersionAsync(int aUsuarioId);
}

public interface IAlvoRepository
{
    Task<List<Alvo>> ListarAsync();
    Task<Alvo?> BuscarPorIdAsync(int aId);
    Task<Alvo?> BuscarPorCodigoAsync(string aCodigo);
    Task<string> ProximoCodigoAsync();
    /// Gera o CodigoInterno (001, 002...) na mesma transação do INSERT; preenche aAlvo.CodigoInterno.
    Task<int> CriarAsync(Alvo aAlvo);
    Task AtualizarAsync(Alvo aAlvo);
    Task DesativarAsync(int aId);
    Task<List<AlvoRota>> ListarRotasPorAlvoAsync(int aAlvoId);
    Task<int> AdicionarRotaAsync(AlvoRota aRota);
    Task RemoverRotaAsync(int aRotaId);
    Task MarcarPermiteAtaqueAsync(int aAlvoId, IReadOnlyCollection<int> aRotaIds);
    Task<List<Conector>> ListarConectoresAsync();
}

public interface IRunRepository
{
    Task<int> CriarCheckagemAsync(RunCheckagem aRun);
    Task<RunCheckagem?> BuscarCheckagemAsync(int aId);
    Task<List<RunCheckagem>> ListarCheckagensPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task AtualizarProgressoCheckagemAsync(int aId, int aProgresso, string aStatus);
    Task ConcluirCheckagemAsync(int aId, int aScore, string aStatus);
    Task<long> SalvarResultadoControleAsync(ResultadoControle aResultado);
    /// <summary>Bloco B: grava com Eixo e NaoAplicavelMotivo (exige a migration 030). Só com Fidelidade:Checks.</summary>
    Task<long> SalvarResultadoControleEixoAsync(ResultadoControle aResultado);

    Task<int> CriarDastAsync(RunDast aRun);
    Task<RunDast?> BuscarDastAsync(int aId);
    Task<List<RunDast>> ListarDastPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task AtualizarProgressoDastAsync(int aId, int aProgresso, string aStatus, string? aZapScanId = null);
    Task RegistrarErroDastAsync(int aId, string aMotivo);
    Task ConcluirDastAsync(int aId, string aStatus, string? aRelatorioUrl = null);
    Task<long> SalvarAlertaDastAsync(AlertaDast aAlerta);
    Task<List<AlertaDast>> ListarAlertasDastAsync(int aRunDastId);

    Task<int> CriarCargaAsync(RunCarga aRun);
    Task<RunCarga?> BuscarCargaAsync(int aId);
    Task<List<RunCarga>> ListarCargaPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task AtualizarProgressoCargaAsync(int aId, int aProgresso, string aStatus);
    Task ConcluirCargaAsync(RunCarga aRun);
    Task SalvarAmostraLatenciaAsync(AmostraLatencia aAmostra);

    Task<List<RunCheckagem>> ListarUltimosJobsAsync(int aLimite = 5);
    Task<List<HistoricoJob>> ListarHistoricoAsync(int? aAlvoId, int aLimite = 100);

    Task<int> CriarValidacaoAsync(RunValidacao aRun);
    Task<RunValidacao?> BuscarValidacaoAsync(int aId);
    Task<List<RunValidacao>> ListarValidacaoPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task AtualizarProgressoValidacaoAsync(int aId, int aProgresso, string aStatus);
    Task ConcluirValidacaoAsync(RunValidacao aRun);
    Task<long> SalvarResultadoValidacaoAsync(ResultadoValidacao aResultado);

    Task<int> CriarSqliLabAsync(RunSqliLab aRun);
    Task<RunSqliLab?> BuscarSqliLabAsync(int aId);
    Task<List<RunSqliLab>> ListarSqliLabPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task AtualizarProgressoSqliLabAsync(int aId, int aProgresso, string aStatus);
    Task ConcluirSqliLabAsync(RunSqliLab aRun);
    Task<long> SalvarResultadoSqliLabAsync(ResultadoSqliLab aResultado);

    /// <summary>Fase 8: o que é preciso pra reproduzir essa execução depois (dbo.RunMetadados).</summary>
    Task RegistrarMetadadosAsync(RunMetadados aMetadados);
}

public interface IPlaybookRepository
{
    Task<List<Playbook>> ListarAsync();
    Task<Playbook?> BuscarPorIdAsync(int aId);
}

public interface IConfiguracaoRepository
{
    Task<List<Configuracao>> ListarAsync();
    Task AlterarAsync(string aChave, string aValor, int? aUsuarioId);
    Task<ProxySaidaConfig?> ObterProxyAsync();
    Task SalvarProxyAsync(bool aHabilitado, string? aUrl, string? aUsuario, string? aSenhaCifrada, int? aUsuarioId);
}

public interface IAuditRepository
{
    Task RegistrarAsync(AuditLog aLog);
}

// ============================================================
// IMPLEMENTAÇÕES
// ============================================================

public class UsuarioRepository(IConfiguration aConfiguration) : IUsuarioRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    public async Task<Usuario?> BuscarPorEmailAsync(string aEmail)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<Usuario>(
            "SELECT * FROM Usuario WHERE Email = @Email AND Ativo = 1", new { Email = aEmail });
    }

    public async Task<Usuario?> BuscarPorIdAsync(int aId)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<Usuario>(
            "SELECT * FROM Usuario WHERE Id = @Id AND Ativo = 1", new { Id = aId });
    }

    public async Task<int> CriarAsync(Usuario aUsuario)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO Usuario (Nome, Email, SenhaHash, Papel, Ativo, CriadoEm)
            OUTPUT INSERTED.Id
            VALUES (@Nome, @Email, @SenhaHash, @Papel, 1, GETUTCDATE())
            """, aUsuario);
    }

    public async Task RegistrarLoginFalhoAsync(int aUsuarioId, DateTime? aBloqueadoAte)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE Usuario SET TentativasFalhas = TentativasFalhas + 1, BloqueadoAte = @BloqueadoAte
             WHERE Id = @Id
            """, new { Id = aUsuarioId, BloqueadoAte = aBloqueadoAte });
    }

    public async Task RegistrarLoginOkAsync(int aUsuarioId)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE Usuario SET TentativasFalhas = 0, BloqueadoAte = NULL WHERE Id = @Id",
            new { Id = aUsuarioId });
    }

    public async Task<int> IncrementarTokenVersionAsync(int aUsuarioId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            UPDATE Usuario SET TokenVersion = TokenVersion + 1
            OUTPUT inserted.TokenVersion
            WHERE Id = @Id
            """, new { Id = aUsuarioId });
    }

    public async Task<int?> ObterTokenVersionAsync(int aUsuarioId)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int?>(
            "SELECT TokenVersion FROM Usuario WHERE Id = @Id", new { Id = aUsuarioId });
    }
}

public class AlvoRepository(IConfiguration aConfiguration) : IAlvoRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    public async Task<List<Alvo>> ListarAsync()
    {
        using var conn = Conn();
        var alvos = (await conn.QueryAsync<Alvo, Conector, Alvo>("""
            SELECT a.*, c.Id, c.Codigo, c.Nome, c.Descricao, c.Ativo
            FROM Alvo a
            INNER JOIN Conector c ON c.Id = a.ConectorId
            WHERE a.Ativo = 1
            ORDER BY a.Nome
            """,
            (alvo, conector) => { alvo.ConectorNav = conector; return alvo; },
            splitOn: "Id")).ToList();

        // Fase 6: uma query só pra todas as rotas (antes era 1 SELECT por alvo — N+1 clássico).
        if (alvos.Count > 0)
        {
            var rotas = (await conn.QueryAsync<AlvoRota>(
                "SELECT * FROM AlvoRota WHERE AlvoId IN @Ids ORDER BY AlvoId, Caminho",
                new { Ids = alvos.Select(a => a.Id) })).ToLookup(r => r.AlvoId);
            foreach (var alvo in alvos)
                alvo.Rotas = rotas[alvo.Id].ToList();
        }

        return alvos;
    }

    public async Task<Alvo?> BuscarPorIdAsync(int aId)
    {
        using var conn = Conn();
        var alvo = await conn.QueryFirstOrDefaultAsync<Alvo>(
            "SELECT * FROM Alvo WHERE Id = @Id AND Ativo = 1", new { Id = aId });
        if (alvo != null)
        {
            alvo.Rotas = await ListarRotasPorAlvoAsync(aId);
            alvo.ConectorNav = await conn.QueryFirstOrDefaultAsync<Conector>(
                "SELECT * FROM Conector WHERE Id = @Id", new { Id = alvo.ConectorId });
        }
        return alvo;
    }

    public async Task<Alvo?> BuscarPorCodigoAsync(string aCodigo)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<Alvo>(
            "SELECT * FROM Alvo WHERE CodigoInterno = @Codigo AND Ativo = 1", new { Codigo = aCodigo });
    }

    // Fase 6: dbo.SeqCodigoAlvo (migration 023) substitui o MAX(CAST(...)) + scan da Alvo inteira
    // a cada cadastro. NEXT VALUE FOR já é atômico sob concorrência — não precisa mais de
    // transação SERIALIZABLE/UPDLOCK/HOLDLOCK só pra gerar o código.
    public async Task<string> ProximoCodigoAsync()
    {
        using var conn = Conn();
        // Não consome a sequence (é só pré-visualização na tela de cadastro): lê o próximo valor
        // direto do catálogo em vez de avançar o contador de verdade.
        var proximo = await conn.ExecuteScalarAsync<long>(
            "SELECT current_value + increment FROM sys.sequences WHERE name = 'SeqCodigoAlvo'");
        return proximo.ToString("000");
    }

    public async Task<int> CriarAsync(Alvo aAlvo)
    {
        using var conn = Conn();

        aAlvo.CodigoInterno = (await conn.ExecuteScalarAsync<long>(
            "SELECT NEXT VALUE FOR dbo.SeqCodigoAlvo")).ToString("000");

        var id = await conn.ExecuteScalarAsync<int>("""
            INSERT INTO Alvo (Nome, CodigoInterno, UrlBase, Ambiente, Tipo, ConectorId,
                HealthPath, SwaggerUrl, AutorizadoParaCarga, RpsMaximo,
                TokenAutorizacaoDono, CredencialLabUsuario, CredencialLabSenhaHash,
                CredencialLab2Usuario, CredencialLab2SenhaHash, CredencialLab2Isolada,
                ModoTesteHeaderNome, ModoTesteToken,
                Ativo, CriadoEm, CriadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@Nome, @CodigoInterno, @UrlBase, @Ambiente, @Tipo, @ConectorId,
                @HealthPath, @SwaggerUrl, @AutorizadoParaCarga, @RpsMaximo,
                @TokenAutorizacaoDono, @CredencialLabUsuario, @CredencialLabSenhaHash,
                @CredencialLab2Usuario, @CredencialLab2SenhaHash, @CredencialLab2Isolada,
                @ModoTesteHeaderNome, @ModoTesteToken,
                1, GETUTCDATE(), @CriadoPorId)
            """, aAlvo);
        return id;
    }

    public async Task AtualizarAsync(Alvo aAlvo)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE Alvo SET
                Nome = @Nome, UrlBase = @UrlBase, Ambiente = @Ambiente,
                Tipo = @Tipo, ConectorId = @ConectorId, HealthPath = @HealthPath,
                SwaggerUrl = @SwaggerUrl, AutorizadoParaCarga = @AutorizadoParaCarga,
                RpsMaximo = @RpsMaximo, TokenAutorizacaoDono = @TokenAutorizacaoDono,
                CredencialLabUsuario = @CredencialLabUsuario,
                CredencialLabSenhaHash = @CredencialLabSenhaHash,
                CredencialLab2Usuario = @CredencialLab2Usuario,
                CredencialLab2SenhaHash = @CredencialLab2SenhaHash,
                CredencialLab2Isolada = @CredencialLab2Isolada,
                ModoTesteHeaderNome = @ModoTesteHeaderNome,
                ModoTesteToken = @ModoTesteToken,
                AlteradoEm = GETUTCDATE()
            WHERE Id = @Id
            """, aAlvo);
    }

    public async Task DesativarAsync(int aId)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE Alvo SET Ativo = 0, AlteradoEm = GETUTCDATE() WHERE Id = @Id",
            new { Id = aId });
    }

    public async Task<List<AlvoRota>> ListarRotasPorAlvoAsync(int aAlvoId)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<AlvoRota>(
            "SELECT * FROM AlvoRota WHERE AlvoId = @AlvoId ORDER BY Caminho",
            new { AlvoId = aAlvoId })).ToList();
    }

    public async Task<int> AdicionarRotaAsync(AlvoRota aRota)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO AlvoRota (AlvoId, Metodo, Caminho, TipoRota, PermiteCarga, PermiteAtaque, Descricao)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @Metodo, @Caminho, @TipoRota, @PermiteCarga, @PermiteAtaque, @Descricao)
            """, aRota);
    }

    public async Task RemoverRotaAsync(int aRotaId)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("DELETE FROM AlvoRota WHERE Id = @Id", new { Id = aRotaId });
    }

    public async Task MarcarPermiteAtaqueAsync(int aAlvoId, IReadOnlyCollection<int> aRotaIds)
    {
        if (aRotaIds.Count == 0) return;
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE AlvoRota SET PermiteAtaque = 1 WHERE AlvoId = @AlvoId AND Id IN @Ids",
            new { AlvoId = aAlvoId, Ids = aRotaIds });
    }

    public async Task<List<Conector>> ListarConectoresAsync()
    {
        using var conn = Conn();
        return (await conn.QueryAsync<Conector>(
            "SELECT * FROM Conector WHERE Ativo = 1 ORDER BY Nome")).ToList();
    }
}

public class RunRepository(IConfiguration aConfiguration) : IRunRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    // --- CHECKAGEM ---

    public async Task<int> CriarCheckagemAsync(RunCheckagem aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunCheckagem (AlvoId, PlaybookId, Status, Progresso, IniciadoEm, IniciadoPorId, Observacoes)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @PlaybookId, 'Aguardando', 0, GETUTCDATE(), @IniciadoPorId, @Observacoes)
            """, aRun);
    }

    public async Task<RunCheckagem?> BuscarCheckagemAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunCheckagem>(
            "SELECT * FROM RunCheckagem WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Resultados = (await conn.QueryAsync<ResultadoControle>(
                "SELECT * FROM ResultadoControle WHERE RunCheckagemId = @Id ORDER BY ColetadoEm",
                new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunCheckagem>> ListarCheckagensPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        var runs = (await conn.QueryAsync<RunCheckagem>("""
            SELECT TOP (@Limite) * FROM RunCheckagem
            WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();

        foreach (var run in runs)
        {
            run.Resultados = (await conn.QueryAsync<ResultadoControle>(
                "SELECT * FROM ResultadoControle WHERE RunCheckagemId = @Id ORDER BY ColetadoEm",
                new { Id = run.Id })).ToList();
        }

        return runs;
    }

    public async Task AtualizarProgressoCheckagemAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunCheckagem SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task ConcluirCheckagemAsync(int aId, int aScore, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunCheckagem SET
                Status = @Status, Progresso = 100,
                ScoreSeguranca = @Score, ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, new { Id = aId, Score = aScore, Status = aStatus });
    }

    public async Task<long> SalvarResultadoControleAsync(ResultadoControle aResultado)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>("""
            INSERT INTO ResultadoControle
                (RunCheckagemId, ControleCodigo, NomeControle, Categoria,
                 Status, Detalhe, Evidencia, Recomendacao, DuracaoMs, ColetadoEm)
            OUTPUT INSERTED.Id
            VALUES (@RunCheckagemId, @ControleCodigo, @NomeControle, @Categoria,
                @Status, @Detalhe, @Evidencia, @Recomendacao, @DuracaoMs, GETUTCDATE())
            """, aResultado);
    }

    public async Task<long> SalvarResultadoControleEixoAsync(ResultadoControle aResultado)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>("""
            INSERT INTO ResultadoControle
                (RunCheckagemId, ControleCodigo, NomeControle, Categoria,
                 Status, Detalhe, Evidencia, Recomendacao, DuracaoMs, ColetadoEm, Eixo, NaoAplicavelMotivo)
            OUTPUT INSERTED.Id
            VALUES (@RunCheckagemId, @ControleCodigo, @NomeControle, @Categoria,
                @Status, @Detalhe, @Evidencia, @Recomendacao, @DuracaoMs, GETUTCDATE(), @Eixo, @NaoAplicavelMotivo)
            """, aResultado);
    }

    // --- DAST ---

    public async Task<int> CriarDastAsync(RunDast aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunDast (AlvoId, Status, Progresso, VetoresSolicitados, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, 'Aguardando', 0, @VetoresSolicitados, GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunDast?> BuscarDastAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunDast>(
            "SELECT * FROM RunDast WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Alertas = await ListarAlertasDastAsync(aId);
        return run;
    }

    public async Task<List<RunDast>> ListarDastPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<RunDast>("""
            SELECT TOP (@Limite) * FROM RunDast
            WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task AtualizarProgressoDastAsync(int aId, int aProgresso, string aStatus, string? aZapScanId = null)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunDast SET Progresso = @Progresso, Status = @Status,
                ZapScanId = COALESCE(@ZapScanId, ZapScanId)
            WHERE Id = @Id AND (Status <> 'Cancelado' OR @Status = 'Cancelado')
            """, new { Id = aId, Progresso = aProgresso, Status = aStatus, ZapScanId = aZapScanId });
    }

    public async Task RegistrarErroDastAsync(int aId, string aMotivo)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunDast SET Status = 'Erro', Progresso = 0, RelatorioUrl = @Motivo, ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, new { Id = aId, Motivo = aMotivo });
    }

    public async Task ConcluirDastAsync(int aId, string aStatus, string? aRelatorioUrl = null)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunDast SET
                Status = CASE WHEN Status = 'Cancelado' THEN 'Cancelado' ELSE @Status END, Progresso = 100, ConcluidoEm = GETUTCDATE(),
                RelatorioUrl = @RelatorioUrl,
                TotalAlertas = (SELECT COUNT(*) FROM AlertaDast WHERE RunDastId = @Id),
                AlertasCritical = (SELECT COUNT(*) FROM AlertaDast WHERE RunDastId = @Id AND Severidade = 'Critical'),
                AlertasHigh = (SELECT COUNT(*) FROM AlertaDast WHERE RunDastId = @Id AND Severidade = 'High'),
                AlertasMedium = (SELECT COUNT(*) FROM AlertaDast WHERE RunDastId = @Id AND Severidade = 'Medium'),
                AlertasLow = (SELECT COUNT(*) FROM AlertaDast WHERE RunDastId = @Id AND Severidade = 'Low')
            WHERE Id = @Id
            """, new { Id = aId, Status = aStatus, RelatorioUrl = aRelatorioUrl });
    }

    public async Task<long> SalvarAlertaDastAsync(AlertaDast aAlerta)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>("""
            INSERT INTO AlertaDast
                (RunDastId, ZapAlertId, Nome, Categoria, Severidade, Url,
                 Parametro, Evidencia, Solucao, Referencia, CweId, WascId, CriadoEm)
            OUTPUT INSERTED.Id
            VALUES (@RunDastId, @ZapAlertId, @Nome, @Categoria, @Severidade, @Url,
                @Parametro, @Evidencia, @Solucao, @Referencia, @CweId, @WascId, GETUTCDATE())
            """, aAlerta);
    }

    public async Task<List<AlertaDast>> ListarAlertasDastAsync(int aRunDastId)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<AlertaDast>("""
            SELECT * FROM AlertaDast WHERE RunDastId = @RunDastId
            ORDER BY
                CASE Severidade WHEN 'Critical' THEN 1 WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END
            """, new { RunDastId = aRunDastId })).ToList();
    }

    // --- CARGA ---

    public async Task<int> CriarCargaAsync(RunCarga aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunCarga
                (AlvoId, Perfil, Status, Progresso, VusConfigurado, VusMaximo,
                 DuracaoSegundos, LimiarAbortErro, IniciadoEm, IniciadoPorId, ConfirmouProducao)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @Perfil, 'Aguardando', 0, @VusConfigurado, @VusMaximo,
                @DuracaoSegundos, @LimiarAbortErro, GETUTCDATE(), @IniciadoPorId, @ConfirmouProducao)
            """, aRun);
    }

    public async Task<RunCarga?> BuscarCargaAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunCarga>(
            "SELECT * FROM RunCarga WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Amostras = (await conn.QueryAsync<AmostraLatencia>(
                "SELECT * FROM AmostraLatencia WHERE RunCargaId = @Id ORDER BY Segundo",
                new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunCarga>> ListarCargaPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<RunCarga>("""
            SELECT TOP (@Limite) * FROM RunCarga
            WHERE AlvoId = @AlvoId ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task AtualizarProgressoCargaAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunCarga SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task ConcluirCargaAsync(RunCarga aRun)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunCarga SET
                Status = @Status, Progresso = 100, ConcluidoEm = GETUTCDATE(),
                TotalRequests = @TotalRequests, TaxaErro = @TaxaErro, RpsMedio = @RpsMedio,
                LatenciaP50Ms = @LatenciaP50Ms, LatenciaP95Ms = @LatenciaP95Ms, LatenciaP99Ms = @LatenciaP99Ms,
                Abortado = @Abortado, MotivoAbort = @MotivoAbort, StatusCodesJson = @StatusCodesJson
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, aRun);
    }

    public async Task SalvarAmostraLatenciaAsync(AmostraLatencia aAmostra)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            INSERT INTO AmostraLatencia (RunCargaId, Segundo, P50Ms, P95Ms, P99Ms, Rps, TaxaErro, ColetadoEm)
            VALUES (@RunCargaId, @Segundo, @P50Ms, @P95Ms, @P99Ms, @Rps, @TaxaErro, GETUTCDATE())
            """, aAmostra);
    }

    public async Task<List<RunCheckagem>> ListarUltimosJobsAsync(int aLimite = 5)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<RunCheckagem>("""
            SELECT TOP (@Limite) * FROM RunCheckagem ORDER BY IniciadoEm DESC
            """, new { Limite = aLimite })).ToList();
    }

    public async Task<List<HistoricoJob>> ListarHistoricoAsync(int? aAlvoId, int aLimite = 100)
    {
        using var conn = Conn();
        return (await conn.QueryAsync<HistoricoJob>("""
            SELECT TOP (@Limite)
                x.Id, x.AlvoId, a.Nome AS AlvoNome, x.Tipo, x.Status, x.Progresso,
                x.IniciadoEm, x.ConcluidoEm, x.Resumo
            FROM (
                SELECT Id, AlvoId, 'Checkagem' AS Tipo, Status, Progresso, IniciadoEm, ConcluidoEm,
                       CONCAT('Score: ', ISNULL(CAST(ScoreSeguranca AS VARCHAR(8)), '—')) AS Resumo
                FROM RunCheckagem
                UNION ALL
                SELECT Id, AlvoId, 'Dast', Status, Progresso, IniciadoEm, ConcluidoEm,
                       CONCAT('Alertas: ', ISNULL(CAST(TotalAlertas AS VARCHAR(8)), '0'))
                FROM RunDast
                UNION ALL
                SELECT Id, AlvoId, 'Carga', Status, Progresso, IniciadoEm, ConcluidoEm,
                       CONCAT(Perfil, ' | p95: ', ISNULL(CAST(LatenciaP95Ms AS VARCHAR(8)), '—'), 'ms')
                FROM RunCarga
                UNION ALL
                SELECT Id, AlvoId, 'Validacao', Status, Progresso, IniciadoEm, ConcluidoEm,
                       CONCAT('Leu: ', ConseguiuLer, ' · Gravou: ', ConseguiuGravar, ' · Expo: ', Exposicoes)
                FROM RunValidacao
            ) x
            INNER JOIN Alvo a ON a.Id = x.AlvoId
            WHERE (@AlvoId IS NULL OR x.AlvoId = @AlvoId)
            ORDER BY x.IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task<int> CriarValidacaoAsync(RunValidacao aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunValidacao (AlvoId, Status, Progresso, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, 'Aguardando', 0, GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunValidacao?> BuscarValidacaoAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunValidacao>(
            "SELECT * FROM RunValidacao WHERE Id = @Id", new { Id = aId });
        if (run == null) return null;
        run.Resultados = (await conn.QueryAsync<ResultadoValidacao>("""
            SELECT * FROM ResultadoValidacao
            WHERE RunValidacaoId = @Id
            ORDER BY ColetadoEm
            """, new { Id = aId })).ToList();
        return run;
    }

    public async Task<List<RunValidacao>> ListarValidacaoPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        var runs = (await conn.QueryAsync<RunValidacao>("""
            SELECT TOP (@Limite) * FROM RunValidacao
            WHERE AlvoId = @AlvoId
            ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();

        foreach (var run in runs)
        {
            run.Resultados = (await conn.QueryAsync<ResultadoValidacao>("""
                SELECT * FROM ResultadoValidacao
                WHERE RunValidacaoId = @Id
                ORDER BY ColetadoEm
                """, new { Id = run.Id })).ToList();
        }
        return runs;
    }

    public async Task AtualizarProgressoValidacaoAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunValidacao SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task ConcluirValidacaoAsync(RunValidacao aRun)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunValidacao SET
                Status = @Status, Progresso = 100,
                TotalProvas = @TotalProvas,
                ConseguiuLer = @ConseguiuLer,
                ConseguiuGravar = @ConseguiuGravar,
                Exposicoes = @Exposicoes,
                IndicadoresInjecao = @IndicadoresInjecao,
                ResumoNarrativa = @ResumoNarrativa,
                ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, aRun);
    }

    public async Task<long> SalvarResultadoValidacaoAsync(ResultadoValidacao aResultado)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>("""
            INSERT INTO ResultadoValidacao
                (RunValidacaoId, TipoProva, Metodo, Rota, Conseguiu, StatusHttp,
                 Detalhe, Evidencia, Recomendacao, Impacto, ColetadoEm)
            OUTPUT INSERTED.Id
            VALUES (@RunValidacaoId, @TipoProva, @Metodo, @Rota, @Conseguiu, @StatusHttp,
                @Detalhe, @Evidencia, @Recomendacao, @Impacto, GETUTCDATE())
            """, aResultado);
    }

    // ============================================================
    // SQL INJECTION LAB
    // ============================================================

    public async Task<int> CriarSqliLabAsync(RunSqliLab aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunSqliLab
                (AlvoId, Modo, Status, Progresso, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @Modo, 'Aguardando', 0, GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunSqliLab?> BuscarSqliLabAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunSqliLab>(
            "SELECT * FROM RunSqliLab WHERE Id = @Id", new { Id = aId });
        if (run != null)
        {
            // Evidência inteira só nas tentativas vulneráveis. Nas seguras ela é o corpo da resposta
            // (alguns KB cada): com milhares de tentativas a run passava de 5 MB e travava a tela.
            run.Resultados = (await conn.QueryAsync<ResultadoSqliLab>("""
                SELECT Id, RunSqliLabId, Categoria, Metodo, Rota, Parametro, Payload, Conseguiu, StatusHttp,
                       TempoRespostaMs, Detalhe, Recomendacao, Impacto, ColetadoEm,
                       CASE WHEN Conseguiu = 1 OR LEN(Evidencia) <= 300 THEN Evidencia
                            ELSE LEFT(Evidencia, 300) + N'… (cortado)' END AS Evidencia
                FROM ResultadoSqliLab
                WHERE RunSqliLabId = @Id
                ORDER BY ColetadoEm
                """, new { Id = aId })).ToList();
        }
        return run;
    }

    public async Task<List<RunSqliLab>> ListarSqliLabPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        var runs = (await conn.QueryAsync<RunSqliLab>("""
            SELECT TOP (@Limite) * FROM RunSqliLab
            WHERE AlvoId = @AlvoId
            ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();

        // Histórico leve: os contadores (Vulneraveis/Seguros/Erros) já ficam na run.
        // Os resultados vêm só em BuscarSqliLabAsync (a tela pedia isto a cada 8 s, com MBs de evidência).
        return runs;
    }

    public async Task AtualizarProgressoSqliLabAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunSqliLab SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task ConcluirSqliLabAsync(RunSqliLab aRun)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunSqliLab SET
                Status = @Status, Progresso = 100,
                TotalTentativas = @TotalTentativas,
                Vulneraveis = @Vulneraveis,
                Seguros = @Seguros,
                Erros = @Erros,
                ResumoNarrativa = @ResumoNarrativa,
                ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, aRun);
    }

    public async Task<long> SalvarResultadoSqliLabAsync(ResultadoSqliLab aResultado)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>("""
            INSERT INTO ResultadoSqliLab
                (RunSqliLabId, Categoria, Metodo, Rota, Parametro, Payload,
                 Conseguiu, StatusHttp, TempoRespostaMs, Detalhe, Evidencia,
                 Recomendacao, Impacto, ColetadoEm)
            OUTPUT INSERTED.Id
            VALUES (@RunSqliLabId, @Categoria, @Metodo, @Rota, @Parametro, @Payload,
                @Conseguiu, @StatusHttp, @TempoRespostaMs, @Detalhe, @Evidencia,
                @Recomendacao, @Impacto, GETUTCDATE())
            """, aResultado);
    }

    public async Task RegistrarMetadadosAsync(RunMetadados aMetadados)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            MERGE RunMetadados WITH (HOLDLOCK) AS alvo
            USING (SELECT @RunTipo AS RunTipo, @RunId AS RunId) AS novo
               ON alvo.RunTipo = novo.RunTipo AND alvo.RunId = novo.RunId
            WHEN MATCHED THEN UPDATE SET
                FerramentaVersao = @FerramentaVersao, CommitSha = @CommitSha,
                ZapVersao = COALESCE(@ZapVersao, alvo.ZapVersao),
                RulesetVersao = COALESCE(@RulesetVersao, alvo.RulesetVersao),
                Seed = COALESCE(@Seed, alvo.Seed),
                NivelAgressividade = COALESCE(@NivelAgressividade, alvo.NivelAgressividade)
            WHEN NOT MATCHED THEN INSERT
                (RunTipo, RunId, FerramentaVersao, CommitSha, ZapVersao, RulesetVersao, Seed, NivelAgressividade)
                VALUES (@RunTipo, @RunId, @FerramentaVersao, @CommitSha, @ZapVersao, @RulesetVersao, @Seed, @NivelAgressividade);
            """, aMetadados);
    }
}

public class PlaybookRepository(IConfiguration aConfiguration) : IPlaybookRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    public async Task<List<Playbook>> ListarAsync()
    {
        using var conn = Conn();
        var playbooks = (await conn.QueryAsync<Playbook>(
            "SELECT * FROM Playbook WHERE Ativo = 1 ORDER BY Nome")).ToList();

        var controles = (await conn.QueryAsync<PlaybookControle>(
            "SELECT * FROM PlaybookControle WHERE Habilitado = 1 ORDER BY Ordem")).ToList();

        foreach (var pb in playbooks)
            pb.Controles = controles.Where(c => c.PlaybookId == pb.Id).ToList();

        return playbooks;
    }

    public async Task<Playbook?> BuscarPorIdAsync(int aId)
    {
        using var conn = Conn();
        var playbook = await conn.QueryFirstOrDefaultAsync<Playbook>(
            "SELECT * FROM Playbook WHERE Id = @Id AND Ativo = 1", new { Id = aId });
        if (playbook == null) return null;

        playbook.Controles = (await conn.QueryAsync<PlaybookControle>("""
            SELECT * FROM PlaybookControle
            WHERE PlaybookId = @Id
            ORDER BY Ordem
            """, new { Id = aId })).ToList();
        return playbook;
    }
}

public class ConfiguracaoRepository(IConfiguration aConfiguration) : IConfiguracaoRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    public async Task<List<Configuracao>> ListarAsync()
    {
        using var conn = new SqlConnection(_connectionString);
        return (await conn.QueryAsync<Configuracao>(
            "SELECT * FROM Configuracao ORDER BY Chave")).ToList();
    }

    public async Task AlterarAsync(string aChave, string aValor, int? aUsuarioId)
    {
        using var conn = new SqlConnection(_connectionString);
        await conn.ExecuteAsync("""
            UPDATE Configuracao SET
                Valor = @Valor, AlteradoEm = GETUTCDATE(), AlteradoPorId = @UsuarioId
            WHERE Chave = @Chave
            """, new { Chave = aChave, Valor = aValor, UsuarioId = aUsuarioId });
    }

    public async Task<ProxySaidaConfig?> ObterProxyAsync()
    {
        using var conn = new SqlConnection(_connectionString);
        return await conn.QuerySingleOrDefaultAsync<ProxySaidaConfig>(
            "SELECT Habilitado, Url, Usuario, SenhaCifrada, AlteradoEm, AlteradoPorId FROM ProxySaidaConfig WHERE Id = 1");
    }

    /// <summary>Grava o proxy. SenhaCifrada = null mantém a senha atual; "" apaga a senha.</summary>
    public async Task SalvarProxyAsync(bool aHabilitado, string? aUrl, string? aUsuario, string? aSenhaCifrada, int? aUsuarioId)
    {
        using var conn = new SqlConnection(_connectionString);
        await conn.ExecuteAsync("""
            UPDATE ProxySaidaConfig SET
                Habilitado = @Habilitado,
                Url = @Url,
                Usuario = @Usuario,
                SenhaCifrada = CASE WHEN @MexeuSenha = 1 THEN @SenhaCifrada ELSE SenhaCifrada END,
                AlteradoEm = GETUTCDATE(),
                AlteradoPorId = @UsuarioId
            WHERE Id = 1
            """, new
        {
            Habilitado = aHabilitado,
            Url = aUrl,
            Usuario = aUsuario,
            MexeuSenha = aSenhaCifrada != null,
            SenhaCifrada = string.IsNullOrEmpty(aSenhaCifrada) ? (string?)null : aSenhaCifrada,
            UsuarioId = aUsuarioId,
        });
    }
}

public class AuditRepository(IConfiguration aConfiguration) : IAuditRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    public async Task RegistrarAsync(AuditLog aLog)
    {
        using var conn = new SqlConnection(_connectionString);
        await conn.ExecuteAsync("""
            INSERT INTO AuditLog (UsuarioId, UsuarioEmail, Acao, AlvoId, AlvoNome, RunId, RunTipo, Ip, Detalhes, OcorreuEm)
            VALUES (@UsuarioId, @UsuarioEmail, @Acao, @AlvoId, @AlvoNome, @RunId, @RunTipo, @Ip, @Detalhes, GETUTCDATE())
            """, aLog);
    }
}

// ============================================================
// ARQUIVOS SENSÍVEIS
// ============================================================

public interface IArquivosRepository
{
    Task<int> CriarAsync(RunArquivos aRun);
    Task<RunArquivos?> BuscarAsync(int aId);
    Task<List<RunArquivos>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20);
    Task<RunArquivos?> BuscarUltimoComPastaAsync(int aAlvoId);
    Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus);
    Task ConcluirAsync(RunArquivos aRun);
    Task SalvarAchadosAsync(int aRunId, IEnumerable<AchadoArquivo> aAchados);
}

public class ArquivosRepository(IConfiguration aConfiguration) : IArquivosRepository
{
    private readonly string _connectionString =
        aConfiguration.GetConnectionString("DefaultConnection")!;

    private SqlConnection Conn() => new(_connectionString);

    public async Task<int> CriarAsync(RunArquivos aRun)
    {
        using var conn = Conn();
        return await conn.ExecuteScalarAsync<int>("""
            INSERT INTO RunArquivos
                (AlvoId, VarrerSite, VarrerCodigo, OrigemCodigo, CaminhoCodigo, Status, Progresso, IniciadoEm, IniciadoPorId)
            OUTPUT INSERTED.Id
            VALUES (@AlvoId, @VarrerSite, @VarrerCodigo, @OrigemCodigo, @CaminhoCodigo, 'Aguardando', 0, GETUTCDATE(), @IniciadoPorId)
            """, aRun);
    }

    public async Task<RunArquivos?> BuscarAsync(int aId)
    {
        using var conn = Conn();
        var run = await conn.QueryFirstOrDefaultAsync<RunArquivos>(
            "SELECT * FROM RunArquivos WHERE Id = @Id", new { Id = aId });
        if (run != null)
            run.Achados = await ListarAchadosAsync(conn, aId);
        return run;
    }

    public async Task<List<RunArquivos>> ListarPorAlvoAsync(int aAlvoId, int aLimite = 20)
    {
        using var conn = Conn();
        // Histórico sem os achados (a tela busca a run completa ao abrir)
        return (await conn.QueryAsync<RunArquivos>("""
            SELECT TOP (@Limite) * FROM RunArquivos
            WHERE AlvoId = @AlvoId
            ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId, Limite = aLimite })).ToList();
    }

    public async Task<RunArquivos?> BuscarUltimoComPastaAsync(int aAlvoId)
    {
        using var conn = Conn();
        return await conn.QueryFirstOrDefaultAsync<RunArquivos>("""
            SELECT TOP 1 * FROM RunArquivos
            WHERE AlvoId = @AlvoId AND OrigemCodigo = 'Pasta'
            ORDER BY IniciadoEm DESC
            """, new { AlvoId = aAlvoId });
    }

    public async Task AtualizarProgressoAsync(int aId, int aProgresso, string aStatus)
    {
        using var conn = Conn();
        await conn.ExecuteAsync(
            "UPDATE RunArquivos SET Progresso = @Progresso, Status = @Status WHERE Id = @Id AND Status <> 'Cancelado'",
            new { Id = aId, Progresso = aProgresso, Status = aStatus });
    }

    public async Task ConcluirAsync(RunArquivos aRun)
    {
        using var conn = Conn();
        await conn.ExecuteAsync("""
            UPDATE RunArquivos SET
                Status = @Status, Progresso = 100,
                TotalVerificados = @TotalVerificados,
                Criticos = @Criticos, Altos = @Altos, Medios = @Medios, Baixos = @Baixos,
                ResumoNarrativa = @ResumoNarrativa,
                ConcluidoEm = GETUTCDATE()
            WHERE Id = @Id AND Status <> 'Cancelado'
            """, aRun);
    }

    public async Task SalvarAchadosAsync(int aRunId, IEnumerable<AchadoArquivo> aAchados)
    {
        using var conn = Conn();
        await conn.OpenAsync();
        using var tx = conn.BeginTransaction();
        foreach (var achado in aAchados)
        {
            achado.RunArquivosId = aRunId;
            // Fidelidade D.3: só o achado que veio com confiança/evidência usa as colunas da migration 035.
            if (achado.Confianca != null || achado.EvidenciaProva != null)
            {
                await conn.ExecuteAsync("""
                    INSERT INTO AchadoArquivo
                        (RunArquivosId, Frente, RegraCodigo, Titulo, Local, Severidade,
                         Evidencia, PorQue, ComoCorrigir, ColetadoEm,
                         Confianca, MotivoConfianca, EvidenciaBaseline, EvidenciaControle, EvidenciaProva)
                    VALUES (@RunArquivosId, @Frente, @RegraCodigo, @Titulo, @Local, @Severidade,
                         @Evidencia, @PorQue, @ComoCorrigir, GETUTCDATE(),
                         @Confianca, @MotivoConfianca, @EvidenciaBaseline, @EvidenciaControle, @EvidenciaProva)
                    """, achado, tx);
                continue;
            }
            await conn.ExecuteAsync("""
                INSERT INTO AchadoArquivo
                    (RunArquivosId, Frente, RegraCodigo, Titulo, Local, Severidade,
                     Evidencia, PorQue, ComoCorrigir, ColetadoEm)
                VALUES (@RunArquivosId, @Frente, @RegraCodigo, @Titulo, @Local, @Severidade,
                     @Evidencia, @PorQue, @ComoCorrigir, GETUTCDATE())
                """, achado, tx);
        }
        tx.Commit();
    }

    private static async Task<List<AchadoArquivo>> ListarAchadosAsync(SqlConnection aConn, int aRunId) =>
        (await aConn.QueryAsync<AchadoArquivo>("""
            SELECT * FROM AchadoArquivo
            WHERE RunArquivosId = @Id
            ORDER BY CASE Severidade WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, Id
            """, new { Id = aRunId })).ToList();
}
