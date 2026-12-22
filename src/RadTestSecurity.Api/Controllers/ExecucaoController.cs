using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

/// <summary>Ações que valem para a execução de qualquer módulo.</summary>
[ApiController]
[Route("api/execucoes")]
[Authorize]
public class ExecucaoController(ICancelamentoService aCancelamento, IResetTestesService aReset) : BaseController
{
    public const string PalavraReset = "RESETAR";
    public record ResetarTestesDto(string? Confirmacao);

    private int UsuarioId => int.Parse(User.FindFirst("sub")!.Value);

    [HttpPost("{tipo}/{runId:int}/cancelar")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Cancelar(string tipo, int runId)
    {
        // Enum.TryParse aceitaria "0", "1"...: só o nome vale.
        if (!Enum.TryParse<TipoJob>(tipo, true, out var t) || !string.Equals(t.ToString(), tipo, StringComparison.OrdinalIgnoreCase))
            return NotFound(new { erro = $"Módulo desconhecido: {tipo}." });
        return await aCancelamento.CancelarAsync(t, runId, UsuarioId)
            ? Ok(new { cancelado = true })
            : Conflict(new { erro = "Este teste já tinha terminado; não há o que cancelar." });
    }

    [HttpPost("resetar")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> Resetar([FromBody] ResetarTestesDto aDto, CancellationToken aCt)
    {
        if (aDto.Confirmacao != PalavraReset)
            return BadRequest(new { erro = $"Digite {PalavraReset} para confirmar." });
        try
        {
            var apagados = await aReset.ResetarAsync(UsuarioId, aCt);
            return Ok(new { total = apagados.Values.Sum(), apagados });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new { erro = ex.Message });
        }
    }
}
