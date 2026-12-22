using System.Data;
using Dapper;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Repositories;

/// <summary>
/// Fila persistida em dbo.Job. Substitui as filas em memória de cada worker:
/// sobrevive a restart da API e permite mais de uma instância processando sem duplicar
/// (Job_Reservar usa READPAST/UPDLOCK, então duas instâncias nunca pegam o mesmo job).
/// </summary>
public interface IJobQueue
{
    Task<long> EnfileirarAsync(TipoJob aTipo, int? aAlvoId, long? aRunId, object? aPayload,
                               byte aPrioridade, CancellationToken aCt);
    Task<JobReserva?> ReservarAsync(TipoJob aTipo, string aWorker, CancellationToken aCt);
    Task ConcluirAsync(long aId, StatusJob aStatus, string? aErro, CancellationToken aCt);
    Task FalharAsync(long aId, string aErro, CancellationToken aCt);
    Task ReenfileirarVencidosAsync(CancellationToken aCt);
    /// <summary>Cancela o job da execução. O tipo é obrigatório: cada módulo tem a própria numeração de runs.</summary>
    Task CancelarPorRunAsync(TipoJob aTipo, long aRunId, CancellationToken aCt);

    /// <summary>
    /// Pulso do job em execução: renova o lease (senão, passados 10 min, o reaper o entregaria a outro worker
    /// em duplicidade) e devolve false se o job ou a execução dele foi cancelado ou apagado.
    /// </summary>
    Task<bool> ManterReservaAsync(JobReserva aJob, CancellationToken aCt);

    /// <summary>Fase 1.6: trava de 1 carga ativa por alvo.</summary>
    Task<bool> TemCargaAtivaAsync(int aAlvoId, long aExcetoId, CancellationToken aCt);

    /// <summary>O próprio worker decide adiar (ex.: carga do mesmo alvo já rodando) — não conta como falha.</summary>
    Task ReagendarAsync(long aId, DateTime aAgendadoParaUtc, CancellationToken aCt);
}

public sealed class JobRepository(IConfiguration aConfig) : IJobQueue
{
    private readonly string _cs = aConfig.GetConnectionString("DefaultConnection")
        ?? throw new InvalidOperationException("ConnectionStrings:DefaultConnection ausente.");
    private const int LeaseMinutos = 10;

    private SqlConnection Conn() => new(_cs);

    public async Task<long> EnfileirarAsync(TipoJob aTipo, int? aAlvoId, long? aRunId,
                                            object? aPayload, byte aPrioridade, CancellationToken aCt)
    {
        const string sql = """
            INSERT INTO dbo.Job (Tipo, AlvoId, RunId, Payload, Prioridade)
            OUTPUT inserted.Id
            VALUES (@tipo, @alvoId, @runId, @payload, @prioridade);
            """;
        await using var conn = Conn();
        return await conn.ExecuteScalarAsync<long>(new CommandDefinition(sql, new
        {
            tipo = aTipo.ToString(),
            alvoId = aAlvoId,
            runId = aRunId,
            payload = aPayload is null ? null : System.Text.Json.JsonSerializer.Serialize(aPayload),
            prioridade = aPrioridade
        }, cancellationToken: aCt));
    }

    public async Task<JobReserva?> ReservarAsync(TipoJob aTipo, string aWorker, CancellationToken aCt)
    {
        await using var conn = Conn();
        var linha = await conn.QuerySingleOrDefaultAsync<(long Id, string Tipo, int? AlvoId,
            long? RunId, string? Payload, byte Tentativas)?>(
            new CommandDefinition("dbo.Job_Reservar",
                new { tipo = aTipo.ToString(), worker = aWorker, leaseMinutos = LeaseMinutos },
                commandType: CommandType.StoredProcedure,
                cancellationToken: aCt));

        return linha is null
            ? null
            : new JobReserva(linha.Value.Id, Enum.Parse<TipoJob>(linha.Value.Tipo),
                             linha.Value.AlvoId, linha.Value.RunId, linha.Value.Payload,
                             linha.Value.Tentativas);
    }

    public async Task ConcluirAsync(long aId, StatusJob aStatus, string? aErro, CancellationToken aCt)
    {
        await using var conn = Conn();
        await conn.ExecuteAsync(new CommandDefinition("dbo.Job_Concluir",
            new { id = aId, status = aStatus.ToString(), erro = aErro },
            commandType: CommandType.StoredProcedure, cancellationToken: aCt));
    }

    public async Task FalharAsync(long aId, string aErro, CancellationToken aCt)
    {
        await using var conn = Conn();
        // Job_Falhar não olha o status: sem esta guarda, devolveria à fila um job que acabou de ser cancelado.
        await conn.ExecuteAsync(new CommandDefinition("""
            SET XACT_ABORT ON;
            BEGIN TRAN;
            IF EXISTS (SELECT 1 FROM dbo.Job WITH (UPDLOCK, HOLDLOCK) WHERE Id = @id AND Status = 'Rodando')
                EXEC dbo.Job_Falhar @Id = @id, @Erro = @erro;
            COMMIT;
            """,
            new { id = aId, erro = aErro.Length > 1000 ? aErro[..1000] : aErro }, cancellationToken: aCt));
    }

    public async Task ReenfileirarVencidosAsync(CancellationToken aCt)
    {
        await using var conn = Conn();
        await conn.ExecuteAsync(new CommandDefinition("dbo.Job_ReenfileirarVencidos",
            commandType: CommandType.StoredProcedure, cancellationToken: aCt));
    }

    public async Task CancelarPorRunAsync(TipoJob aTipo, long aRunId, CancellationToken aCt)
    {
        await using var conn = Conn();
        await conn.ExecuteAsync(new CommandDefinition("""
            UPDATE dbo.Job SET Status = 'Cancelado', ConcluidoEm = SYSUTCDATETIME(), LeaseAte = NULL
             WHERE Tipo = @tipo AND RunId = @runId AND Status IN ('Aguardando','Rodando');
            """, new { tipo = aTipo.ToString(), runId = aRunId }, cancellationToken: aCt));
    }

    public async Task<bool> ManterReservaAsync(JobReserva aJob, CancellationToken aCt)
    {
        await using var conn = Conn();
        return await conn.ExecuteScalarAsync<bool>(new CommandDefinition($"""
            UPDATE dbo.Job SET LeaseAte = DATEADD(MINUTE, @lease, SYSUTCDATETIME())
             WHERE Id = @id AND Status = 'Rodando' AND LeaseAte < DATEADD(MINUTE, @lease - 2, SYSUTCDATETIME());
            SELECT CASE WHEN EXISTS (SELECT 1 FROM dbo.Job WHERE Id = @id AND Status <> 'Cancelado')
                         AND (@runId IS NULL OR EXISTS
                              (SELECT 1 FROM dbo.{ExecucaoRepository.Tabela(aJob.Tipo)} WHERE Id = @runId AND Status <> 'Cancelado'))
                        THEN 1 ELSE 0 END;
            """, new { id = aJob.Id, runId = aJob.RunId, lease = LeaseMinutos }, cancellationToken: aCt));
    }

    public async Task<bool> TemCargaAtivaAsync(int aAlvoId, long aExcetoId, CancellationToken aCt)
    {
        await using var conn = Conn();
        return await conn.ExecuteScalarAsync<bool>(new CommandDefinition("dbo.Job_TemCargaAtiva",
            new { alvoId = aAlvoId, excetoId = aExcetoId }, commandType: CommandType.StoredProcedure,
            cancellationToken: aCt));
    }

    public async Task ReagendarAsync(long aId, DateTime aAgendadoParaUtc, CancellationToken aCt)
    {
        await using var conn = Conn();
        await conn.ExecuteAsync(new CommandDefinition("dbo.Job_Reagendar",
            new { id = aId, agendadoPara = aAgendadoParaUtc }, commandType: CommandType.StoredProcedure,
            cancellationToken: aCt));
    }
}
