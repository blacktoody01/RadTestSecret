using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

/// <summary>
/// Painel Live Ops: o front chama a cada ~1s com o último Seq que já tem. Jobs e fila vêm do banco
/// (vale para todas as instâncias); as linhas do terminal e o tráfego vêm do barramento desta instância.
/// </summary>
[ApiController]
[Route("api/liveops")]
[Authorize]
public class LiveOpsController(LiveOpsBus aBus, IConfiguration aConfig) : BaseController
{
    private sealed record JobLinha(long Id, string Tipo, long? RunId, int? AlvoId, string? AlvoNome, string? UrlBase,
                                   string? Ambiente, string? Worker, DateTime? IniciadoEm, byte Tentativas, string Status);

    [HttpGet]
    public async Task<IActionResult> Obter([FromQuery] long desde = 0, CancellationToken aCt = default)
    {
        List<JobLinha> jobs = [];
        int fila = 0;
        Dictionary<string, int> achados = [];
        string? erroBanco = null;
        try
        {
            await using var conn = new SqlConnection(aConfig.GetConnectionString("DefaultConnection"));
            using var multi = await conn.QueryMultipleAsync(new CommandDefinition("""
                SELECT j.Id, j.Tipo, j.RunId, j.AlvoId, a.Nome AS AlvoNome, a.UrlBase, a.Ambiente, j.Worker, j.IniciadoEm, j.Tentativas, j.Status
                  FROM dbo.Job j LEFT JOIN dbo.Alvo a ON a.Id = j.AlvoId
                 WHERE j.Status IN ('Rodando','Aguardando')
                 ORDER BY CASE j.Status WHEN 'Rodando' THEN 0 ELSE 1 END, j.IniciadoEm, j.Id;
                SELECT COUNT(*) FROM dbo.Job WHERE Status = 'Aguardando';
                SELECT Severidade, COUNT(*) AS Qtd FROM dbo.Achado
                 WHERE Status IN ('Aberto','Reincidente') AND UltimaVez >= DATEADD(HOUR, -24, GETUTCDATE())
                 GROUP BY Severidade;
                """, cancellationToken: aCt));
            jobs = (await multi.ReadAsync<JobLinha>()).ToList();
            fila = await multi.ReadSingleAsync<int>();
            achados = (await multi.ReadAsync<(string Severidade, int Qtd)>()).ToDictionary(x => x.Severidade, x => x.Qtd);
        }
        catch (Exception ex) when (ex is SqlException or InvalidOperationException)
        {
            erroBanco = "Banco indisponível: jobs e fila não puderam ser lidos.";
        }

        var trafego = aBus.Trafego();
        var ultimos5 = trafego.TakeLast(5).ToList();
        return Ok(new
        {
            agoraUtc = DateTime.UtcNow,
            iniciadoEmUtc = aBus.IniciadoEmUtc,
            ultimoSeq = aBus.UltimoSeq,
            eventos = aBus.Desde(desde),
            jobs = jobs.Select(j => new
            {
                j.Id, j.Tipo, j.RunId, j.AlvoId, j.AlvoNome, j.Ambiente, j.Worker, j.Tentativas, j.Status,
                host = Uri.TryCreate(j.UrlBase, UriKind.Absolute, out var u) ? u.Host : j.UrlBase,
                iniciadoEmUtc = j.IniciadoEm is { } d ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : (DateTime?)null,
            }),
            fila,
            achados24h = achados,
            reqPorSegundo = ultimos5.Count == 0 ? 0 : ultimos5.Sum(t => t.Ok + t.Erro) / (double)ultimos5.Count,
            trafego = trafego.Select(t => new { ok = t.Ok, erro = t.Erro }),
            topHosts = aBus.TopHosts().Select(h => new { host = h.Host, qtd = h.Qtd }),
            proxy = ProxySaida.Ativo,
            erroBanco,
        });
    }
}
