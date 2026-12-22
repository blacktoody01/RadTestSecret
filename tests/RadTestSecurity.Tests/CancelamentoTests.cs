using Dapper;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

public class CancelamentoTests
{
    private static readonly TimeSpan Espera = TimeSpan.FromSeconds(15);

    /// <summary>Fila com um único job; anota como ele terminou.</summary>
    private sealed class FilaFake(JobReserva aJob) : IJobQueue
    {
        private int _entregue;
        public volatile bool Reservado = true;
        public readonly TaskCompletionSource<string> Fim = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<JobReserva?> ReservarAsync(TipoJob aTipo, string aWorker, CancellationToken aCt) =>
            Task.FromResult(Interlocked.Exchange(ref _entregue, 1) == 0 ? aJob : null);
        public Task<bool> ManterReservaAsync(JobReserva aReserva, CancellationToken aCt) => Task.FromResult(Reservado);
        public Task ConcluirAsync(long aId, StatusJob aStatus, string? aErro, CancellationToken aCt)
        {
            Fim.TrySetResult(aStatus.ToString());
            return Task.CompletedTask;
        }
        public Task FalharAsync(long aId, string aErro, CancellationToken aCt)
        {
            Fim.TrySetResult("Falhar: " + aErro);
            return Task.CompletedTask;
        }
        public Task<long> EnfileirarAsync(TipoJob aTipo, int? aAlvoId, long? aRunId, object? aPayload, byte aPrioridade, CancellationToken aCt) => throw new NotSupportedException();
        public Task ReenfileirarVencidosAsync(CancellationToken aCt) => throw new NotSupportedException();
        public Task CancelarPorRunAsync(TipoJob aTipo, long aRunId, CancellationToken aCt) => throw new NotSupportedException();
        public Task<bool> TemCargaAtivaAsync(int aAlvoId, long aExcetoId, CancellationToken aCt) => throw new NotSupportedException();
        public Task ReagendarAsync(long aId, DateTime aAgendadoParaUtc, CancellationToken aCt) => throw new NotSupportedException();
    }

    private sealed class WorkerFake(IServiceScopeFactory aScopes, Func<CancellationToken, Task> aCorpo)
        : JobWorkerBase(aScopes, NullLogger.Instance)
    {
        public readonly TaskCompletionSource Comecou = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override TipoJob Tipo => TipoJob.Check;
        protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aScope, CancellationToken aCt)
        {
            Comecou.TrySetResult();
            await aCorpo(aCt);
            return StatusJob.Concluido;
        }
    }

    private static JobReserva Job(long aId, TipoJob aTipo, long aRunId) => new(aId, aTipo, null, aRunId, null, 1);

    private static async Task<(string Fim, bool Executou, int Ativos)> RodarAsync(
        Func<CancellationToken, Task> aCorpo, Action<FilaFake, CancelamentoRegistry>? aAoComecar = null, bool aReservado = true)
    {
        var fila = new FilaFake(Job(1, TipoJob.Check, 7)) { Reservado = aReservado };
        var registro = new CancelamentoRegistry();
        await using var sp = new ServiceCollection().AddSingleton<IJobQueue>(fila).AddSingleton(registro).BuildServiceProvider();
        using var worker = new WorkerFake(sp.GetRequiredService<IServiceScopeFactory>(), aCorpo);
        await worker.StartAsync(CancellationToken.None);
        if (aAoComecar != null)
        {
            await worker.Comecou.Task.WaitAsync(Espera);
            aAoComecar(fila, registro);
        }
        var fim = await fila.Fim.Task.WaitAsync(Espera);
        await worker.StopAsync(CancellationToken.None); // espera o job em voo terminar de soltar o registro
        return (fim, worker.Comecou.Task.IsCompleted, registro.Ativos);
    }

    private static Task AteCancelar(CancellationToken aCt) => Task.Delay(Timeout.Infinite, aCt);

    [Fact]
    public async Task Cancelar_pelo_registro_interrompe_o_worker_e_conclui_cancelado()
    {
        var (fim, _, ativos) = await RodarAsync(AteCancelar, (_, r) => r.Cancelar(TipoJob.Check, 7));
        Assert.Equal("Cancelado", fim);
        Assert.Equal(0, ativos);
    }

    [Fact]
    public async Task Worker_que_engole_o_cancelamento_tambem_termina_cancelado()
    {
        var (fim, _, _) = await RodarAsync(async ct =>
        {
            try { await AteCancelar(ct); } catch (OperationCanceledException) { }
        }, (_, r) => r.Cancelar(TipoJob.Check, 7));
        Assert.Equal("Cancelado", fim);
    }

    [Fact]
    public async Task Excecao_qualquer_durante_o_cancelamento_nao_vira_falha()
    {
        var (fim, _, _) = await RodarAsync(async ct =>
        {
            try { await AteCancelar(ct); } catch (OperationCanceledException) { throw new HttpRequestException("cortada"); }
        }, (_, r) => r.Cancelar(TipoJob.Check, 7));
        Assert.Equal("Cancelado", fim);
    }

    [Fact]
    public async Task Cancelado_no_banco_por_outra_instancia_interrompe_o_worker()
    {
        var (fim, _, _) = await RodarAsync(AteCancelar, (f, _) => f.Reservado = false);
        Assert.Equal("Cancelado", fim);
    }

    [Fact]
    public async Task Cancelado_antes_de_comecar_nao_executa()
    {
        var (fim, executou, _) = await RodarAsync(_ => Task.CompletedTask, aReservado: false);
        Assert.Equal("Cancelado", fim);
        Assert.False(executou);
    }

    [Fact]
    public async Task Erro_sem_cancelamento_vai_para_nova_tentativa()
    {
        var (fim, _, ativos) = await RodarAsync(_ => throw new InvalidOperationException("quebrou"));
        Assert.Equal("Falhar: quebrou", fim);
        Assert.Equal(0, ativos);
    }

    [Fact]
    public async Task Timeout_sem_cancelamento_do_usuario_tambem_e_falha()
    {
        var (fim, _, _) = await RodarAsync(_ => throw new TaskCanceledException("timeout"));
        Assert.Equal("Falhar: timeout", fim);
    }

    [Fact]
    public async Task Sem_cancelamento_conclui_normalmente()
    {
        var (fim, _, _) = await RodarAsync(_ => Task.CompletedTask);
        Assert.Equal("Concluido", fim);
    }

    [Fact]
    public void Registro_cancela_so_o_modulo_e_a_execucao_pedidos()
    {
        var registro = new CancelamentoRegistry();
        using var check = registro.Registrar(Job(1, TipoJob.Check, 7));
        using var dast = registro.Registrar(Job(2, TipoJob.Dast, 7));
        using var outro = registro.Registrar(Job(3, TipoJob.Check, 8));

        registro.Cancelar(TipoJob.Check, 7);
        Assert.True(check.IsCancellationRequested);
        Assert.False(dast.IsCancellationRequested);
        Assert.False(outro.IsCancellationRequested);

        registro.Remover(1);
        Assert.Equal(2, registro.Ativos);
        registro.CancelarTodos();
        Assert.True(dast.IsCancellationRequested && outro.IsCancellationRequested);
    }

    [Fact]
    public void Reset_nao_inclui_cadastros()
    {
        string[] cadastros =
        [
            "Alvo", "AlvoRota", "AlvoHostPermitido", "AutorizacaoEscopo", "JanelaExecucao", "ExcecaoAchado", "AuditLog",
            "Usuario", "Conector", "Configuracao", "ProxySaidaConfig", "PoliticaVarredura", "Playbook", "PlaybookControle",
            "ChaveProtecaoDados",
        ];
        Assert.Empty(ExecucaoRepository.TabelasDeTeste.Intersect(cadastros, StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public void Reset_apaga_a_execucao_de_todos_os_modulos() =>
        Assert.All(Enum.GetValues<TipoJob>(), t => Assert.Contains(ExecucaoRepository.Tabela(t), ExecucaoRepository.TabelasDeTeste));

    [Theory]
    [InlineData("Evidencia", "Achado")]
    [InlineData("Achado", "RunVarredura")]
    [InlineData("ResultadoControle", "RunCheckagem")]
    [InlineData("AlertaDast", "RunDast")]
    [InlineData("AmostraLatencia", "RunCarga")]
    [InlineData("ResultadoValidacao", "RunValidacao")]
    [InlineData("ResultadoSqliLab", "RunSqliLab")]
    [InlineData("AchadoArquivo", "RunArquivos")]
    [InlineData("ReconItem", "RunRecon")]
    [InlineData("ExploracaoPasso", "RunExploracao")]
    [InlineData("VarreduraEtapa", "RunVarredura")]
    public void Reset_apaga_a_filha_antes_da_mae(string aFilha, string aMae)
    {
        var ordem = ExecucaoRepository.TabelasDeTeste.ToList();
        Assert.InRange(ordem.IndexOf(aFilha), 0, ordem.IndexOf(aMae) - 1);
    }

    [Theory]
    [InlineData("Recon", TipoJob.Recon)]
    [InlineData("Arquivos", TipoJob.Arquivos)]
    [InlineData("Checkagem", TipoJob.Check)]
    [InlineData("Validacao", TipoJob.Validacao)]
    [InlineData("SqliLab", TipoJob.SqliLab)]
    [InlineData("Dast", TipoJob.Dast)]
    [InlineData("Exploracao", TipoJob.Exploracao)]
    [InlineData("Carga", TipoJob.Carga)]
    public void Etapa_da_varredura_vira_tipo_de_job(string aEtapa, TipoJob aTipo) =>
        Assert.Equal(aTipo, CancelamentoService.TipoDaEtapa(aEtapa));
}

/// <summary>O reset esvazia o banco: não pode rodar junto com outros testes que usam o mesmo.</summary>
[CollectionDefinition("SqlReset", DisableParallelization = true)]
public class SqlResetCollection;

/// <summary>
/// Contra SQL Server de verdade. Só roda com RADTEST_SQL_INTEGRACAO apontando para um banco descartável já migrado;
/// sem ela não faz nada. O teste de reset ainda exige que o nome do banco termine em _CI ou _UT.
/// </summary>
[Collection("SqlReset")]
public class CancelamentoSqlTests
{
    private static readonly string? Conexao = Environment.GetEnvironmentVariable("RADTEST_SQL_INTEGRACAO");

    private static IConfiguration Config() => new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { ["ConnectionStrings:DefaultConnection"] = Conexao }).Build();

    private static Task<int> CriarAlvoAsync(SqlConnection aConn) => aConn.ExecuteScalarAsync<int>("""
        INSERT INTO Alvo (Nome, CodigoInterno, UrlBase, Ambiente, Tipo, ConectorId)
        VALUES (@Codigo, @Codigo, 'http://canc.test/', 'Dev', 'Generico', (SELECT TOP 1 Id FROM Conector));
        DECLARE @Id INT = SCOPE_IDENTITY();
        INSERT INTO AlvoRota (AlvoId, Metodo, Caminho, TipoRota) VALUES (@Id, 'GET', '/a', 'Publica'), (@Id, 'GET', '/b', 'Autenticada');
        SELECT @Id;
        """, new { Codigo = "CANC-" + Guid.NewGuid().ToString("N")[..8] });

    private static Task LimparAsync(SqlConnection aConn, int aAlvoId) => aConn.ExecuteAsync("""
        DELETE FROM Job WHERE AlvoId = @Id;
        DELETE FROM RunCheckagem WHERE AlvoId = @Id;
        DELETE FROM Alvo WHERE Id = @Id;
        """, new { Id = aAlvoId });

    private static Task<string> StatusJobAsync(SqlConnection aConn, long aId) =>
        aConn.ExecuteScalarAsync<string>("SELECT Status FROM Job WHERE Id = @Id", new { Id = aId })!;

    private static Task<int> CriarCheckagemAsync(SqlConnection aConn, int aAlvoId) => aConn.ExecuteScalarAsync<int>("""
        INSERT INTO RunCheckagem (AlvoId, Status, IniciadoPorId) OUTPUT INSERTED.Id
        VALUES (@AlvoId, 'Rodando', (SELECT TOP 1 Id FROM Usuario))
        """, new { AlvoId = aAlvoId });

    [Fact]
    public async Task Cancelar_job_atinge_so_o_modulo_pedido_e_falha_nao_o_revive()
    {
        if (string.IsNullOrWhiteSpace(Conexao)) return;
        await using var conn = new SqlConnection(Conexao);
        var fila = new JobRepository(Config());
        var alvoId = await CriarAlvoAsync(conn);
        try
        {
            const long run = 987654321;
            var check = await fila.EnfileirarAsync(TipoJob.Check, alvoId, run, null, 5, default);
            var dast = await fila.EnfileirarAsync(TipoJob.Dast, alvoId, run, null, 5, default);
            await conn.ExecuteAsync(
                "UPDATE Job SET Status = 'Rodando', Tentativas = 1, LeaseAte = DATEADD(MINUTE, 10, SYSUTCDATETIME()) WHERE AlvoId = @Id",
                new { Id = alvoId });

            await fila.CancelarPorRunAsync(TipoJob.Check, run, default);
            Assert.Equal("Cancelado", await StatusJobAsync(conn, check));
            Assert.Equal("Rodando", await StatusJobAsync(conn, dast));

            await fila.FalharAsync(check, "erro tardio", default);
            Assert.Equal("Cancelado", await StatusJobAsync(conn, check));
            await fila.FalharAsync(dast, "erro normal", default);
            Assert.Equal("Aguardando", await StatusJobAsync(conn, dast)); // sem cancelamento, continua tentando de novo
        }
        finally { await LimparAsync(conn, alvoId); }
    }

    [Fact]
    public async Task Cancelado_e_status_final_e_o_pulso_percebe()
    {
        if (string.IsNullOrWhiteSpace(Conexao)) return;
        await using var conn = new SqlConnection(Conexao);
        var config = Config();
        var fila = new JobRepository(config);
        var execucoes = new ExecucaoRepository(config);
        var runs = new RunRepository(config);
        var alvoId = await CriarAlvoAsync(conn);
        try
        {
            var runId = await CriarCheckagemAsync(conn, alvoId);
            var jobId = await fila.EnfileirarAsync(TipoJob.Check, alvoId, runId, null, 5, default);
            // Lease quase vencido: o pulso tem de renovar.
            await conn.ExecuteAsync("UPDATE Job SET Status = 'Rodando', LeaseAte = DATEADD(MINUTE, 1, SYSUTCDATETIME()) WHERE Id = @Id", new { Id = jobId });
            var job = new JobReserva(jobId, TipoJob.Check, alvoId, runId, null, 1);

            Assert.True(await fila.ManterReservaAsync(job, default));
            Assert.True(await conn.ExecuteScalarAsync<int>(
                "SELECT DATEDIFF(MINUTE, SYSUTCDATETIME(), LeaseAte) FROM Job WHERE Id = @Id", new { Id = jobId }) >= 8);

            Assert.True(await execucoes.CancelarRunAsync(TipoJob.Check, runId));
            Assert.False(await execucoes.CancelarRunAsync(TipoJob.Check, runId)); // já terminou
            Assert.False(await fila.ManterReservaAsync(job, default));

            await runs.AtualizarProgressoCheckagemAsync(runId, 50, "Rodando");
            await runs.ConcluirCheckagemAsync(runId, 100, "Concluido");
            Assert.Equal("Cancelado", await conn.ExecuteScalarAsync<string>("SELECT Status FROM RunCheckagem WHERE Id = @Id", new { Id = runId }));
        }
        finally { await LimparAsync(conn, alvoId); }
    }

    [Fact]
    public async Task Reset_apaga_testes_e_mantem_alvos_e_rotas()
    {
        if (string.IsNullOrWhiteSpace(Conexao)) return;
        var banco = new SqlConnectionStringBuilder(Conexao).InitialCatalog;
        if (!banco.EndsWith("_CI", StringComparison.OrdinalIgnoreCase) && !banco.EndsWith("_UT", StringComparison.OrdinalIgnoreCase))
            return; // o reset esvazia o banco inteiro: nunca fora de um descartável

        await using var conn = new SqlConnection(Conexao);
        var alvoId = await CriarAlvoAsync(conn);
        try
        {
            var runId = await CriarCheckagemAsync(conn, alvoId);
            await new JobRepository(Config()).EnfileirarAsync(TipoJob.Check, alvoId, runId, null, 5, default);
            // Achado → RunVarredura e Evidencia → Achado não têm cascade: provam a ordem.
            await conn.ExecuteAsync("""
                INSERT INTO RunVarredura (AlvoId, PoliticaId, PoliticaJson, IniciadoPorId)
                VALUES (@AlvoId, (SELECT TOP 1 Id FROM PoliticaVarredura), '{}', (SELECT TOP 1 Id FROM Usuario));
                DECLARE @Run INT = SCOPE_IDENTITY();
                INSERT INTO Achado (AlvoId, Etapa, Chave, Titulo, Severidade, PrimeiroRunId, UltimoRunId)
                VALUES (@AlvoId, 'Checkagem', 'X', 'X', 'Low', @Run, @Run);
                INSERT INTO Evidencia (AchadoId, ConteudoMascarado, Hash) VALUES (SCOPE_IDENTITY(), 'x', REPLICATE('0', 64));
                """, new { AlvoId = alvoId });
            var alvos = await conn.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM Alvo");
            var rotas = await conn.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM AlvoRota");

            var apagados = await new ExecucaoRepository(Config()).ApagarTudoAsync();

            Assert.True(apagados["Evidencia"] >= 1 && apagados["Achado"] >= 1 && apagados["RunCheckagem"] >= 1 && apagados["Job"] >= 1);
            foreach (var tabela in ExecucaoRepository.TabelasDeTeste)
                Assert.Equal(0, await conn.ExecuteScalarAsync<int>($"SELECT COUNT(*) FROM dbo.{tabela}"));
            Assert.Equal(alvos, await conn.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM Alvo"));
            Assert.Equal(rotas, await conn.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM AlvoRota"));
        }
        finally { await LimparAsync(conn, alvoId); }
    }
}
