using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

// ============================================================
// LAUDO DE PENTEST CONTROLLER
// ============================================================
// GET api/laudos/checkagem/{runId}  → laudo CVSS v3.1 de uma Checkagem
// GET api/laudos/varredura/{runId}  → laudo agregado de uma Varredura
// ?formato=md (ou markdown) devolve text/markdown em vez de JSON.

[ApiController]
[Route("api/laudos")]
[Authorize(Roles = "Analista,Admin")]
public class LaudoController(ILaudoService aLaudoService) : BaseController
{
    [HttpGet("checkagem/{runId:int}")]
    public Task<IActionResult> Checkagem(int runId, [FromQuery] string? formato) =>
        Responder(aLaudoService.GerarDeCheckagemAsync(runId), formato, "checkagem", runId);

    [HttpGet("varredura/{runId:int}")]
    public Task<IActionResult> Varredura(int runId, [FromQuery] string? formato) =>
        Responder(aLaudoService.GerarDeVarreduraAsync(runId), formato, "varredura", runId);

    private async Task<IActionResult> Responder(Task<LaudoDto?> aGerar, string? aFormato, string aTipo, int aRunId)
    {
        var laudo = await aGerar;
        if (laudo == null)
            return NotFound(new { erro = $"Run de {aTipo} #{aRunId} não encontrado." });

        if (EhMarkdown(aFormato))
        {
            var md = aLaudoService.ParaMarkdown(laudo);
            return File(Encoding.UTF8.GetBytes(md), "text/markdown; charset=utf-8", $"laudo-{aTipo}-{aRunId}.md");
        }

        return Ok(laudo);
    }

    private static bool EhMarkdown(string? aFormato) =>
        string.Equals(aFormato, "md", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(aFormato, "markdown", StringComparison.OrdinalIgnoreCase);
}
