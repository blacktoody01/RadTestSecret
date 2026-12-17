using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

[ApiController]
[Route("api/achados")]
[Authorize]
public class AchadoController(IAchadoService aService, IVarreduraService aVarredura) : ControllerBase
{
    // O token do RadTest carrega o id do usuário em "sub" (igual aos outros controllers).
    private int UsuarioId => int.Parse(User.FindFirst("sub")?.Value ?? "0");

    private async Task<IActionResult> Tratar(Func<Task<IActionResult>> aAcao)
    {
        try { return await aAcao(); }
        catch (InvalidOperationException ex) { return BadRequest(new { erro = ex.Message }); }
        catch (KeyNotFoundException ex) { return NotFound(new { erro = ex.Message }); }
    }

    [HttpGet("{alvoId:int}")]
    public Task<IActionResult> Listar(int alvoId, [FromQuery] string? status, [FromQuery] string? severidade) =>
        Tratar(async () => Ok(await aService.ListarAsync(alvoId, status, severidade)));

    [HttpGet("{alvoId:int}/resumo")]
    public async Task<IActionResult> Resumo(int alvoId) => Ok(await aService.ResumoAsync(alvoId));

    public record MudarStatusDto(string Status, string Motivo);

    [HttpPatch("{id:int}/status")]
    [Authorize(Policy = "Analista")]
    public Task<IActionResult> MudarStatus(int id, MudarStatusDto aDto) => Tratar(async () =>
        await aService.MudarStatusAsync(id, aDto.Status, aDto.Motivo, UsuarioId)
            ? NoContent() : NotFound());

    /// <summary>Re-executa só as etapas que têm achado aberto, para confirmar correção.</summary>
    [HttpPost("reteste/{alvoId:int}")]
    [Authorize(Policy = "Analista")]
    public Task<IActionResult> Reteste(int alvoId, [FromQuery] bool confirmouProducao = false) => Tratar(async () =>
    {
        var etapas = await aService.EtapasComAchadoAbertoAsync(alvoId);
        if (etapas.Count == 0)
            return BadRequest(new { erro = "Nenhum achado aberto neste alvo: não há o que retestar." });

        var runId = await aVarredura.IniciarAsync(new IniciarVarreduraForm
        {
            AlvoId = alvoId,
            ConfirmacaoExplicita = true,
            ConfirmouProducao = confirmouProducao,
            Perfil = "Completo",
            Etapas = etapas,
        }, UsuarioId, User.FindFirst("papel")?.Value, "Reteste");
        return Accepted(new { runId, etapas });
    });
}
