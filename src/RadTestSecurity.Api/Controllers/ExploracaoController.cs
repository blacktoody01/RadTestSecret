using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

[ApiController]
[Route("api/exploracao")]
[Authorize]
public class ExploracaoController(IExploracaoService aService) : ControllerBase
{
    private int UsuarioId => int.Parse(User.FindFirst("sub")?.Value ?? "0");

    private async Task<IActionResult> Tratar(Func<Task<IActionResult>> aAcao)
    {
        try { return await aAcao(); }
        catch (InvalidOperationException ex) { return BadRequest(new { erro = ex.Message }); }
        catch (KeyNotFoundException ex) { return NotFound(new { erro = ex.Message }); }
    }

    public record IniciarExploracaoDto(int AlvoId, List<string>? Cadeias, bool ConfirmacaoExplicita = false);

    [HttpPost]
    [Authorize(Policy = "Analista")]
    public Task<IActionResult> Iniciar(IniciarExploracaoDto aDto) => Tratar(async () =>
        Accepted(new { runId = await aService.IniciarAsync(new IniciarExploracaoForm
        {
            AlvoId = aDto.AlvoId,
            Cadeias = aDto.Cadeias ?? CadeiasExploracao.Todas.ToList(),
            ConfirmacaoExplicita = aDto.ConfirmacaoExplicita,
        }, UsuarioId, User.FindFirst("papel")?.Value) }));

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id) =>
        await aService.BuscarAsync(id) is { } run ? Ok(run) : NotFound();

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> Listar(int alvoId) => Ok(await aService.ListarPorAlvoAsync(alvoId));

    [HttpPost("{id:int}/cancelar")]
    [Authorize(Policy = "Analista")]
    public async Task<IActionResult> Cancelar(int id) =>
        await aService.CancelarAsync(id, UsuarioId) ? NoContent() : NotFound();
}
