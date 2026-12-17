using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Controllers;

[ApiController]
[Route("api/achados")]
[Authorize]
public class AchadoController(IAchadoService aService, IVarreduraService aVarredura, IAlvoRepository aAlvoRepo) : BaseController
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

    /// <summary>Fase 10: exporta em SARIF 2.1.0 — CI (GitHub Code Scanning etc.) importa direto.</summary>
    [HttpGet("{alvoId:int}/sarif")]
    public async Task<IActionResult> Sarif(int alvoId, [FromQuery] string? status, [FromQuery] string? severidade)
    {
        var achados = await aService.ListarAsync(alvoId, status, severidade);
        var versao = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "dev";
        var sarif = SarifExport.Gerar(achados, versao);
        return File(System.Text.Encoding.UTF8.GetBytes(sarif), "application/sarif+json", $"radtest-alvo-{alvoId}.sarif");
    }

    public record MudarStatusDto(string Status, string Motivo);

    [HttpPatch("{id:int}/status")]
    [Authorize(Policy = "Analista")]
    public Task<IActionResult> MudarStatus(int id, MudarStatusDto aDto) => Tratar(async () =>
        await aService.MudarStatusAsync(id, aDto.Status, aDto.Motivo, UsuarioId)
            ? NoContent() : NotFound());

    /// <summary>Re-executa só as etapas que têm achado aberto, para confirmar correção.</summary>
    [HttpPost("reteste/{alvoId:int}")]
    [Authorize(Policy = "Analista")]
    public Task<IActionResult> Reteste(int alvoId, [FromQuery] bool confirmouProducao = false, [FromQuery] string? perfil = null) => Tratar(async () =>
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(alvoId)
            ?? throw new KeyNotFoundException($"Alvo {alvoId} não encontrado.");

        // Sem perfil explícito: produção só observa (Passivo); os demais ambientes rodam Completo.
        perfil ??= alvo.Ambiente == "Cliente" ? PerfilVarredura.Passivo : PerfilVarredura.Completo;
        if (!PerfilVarredura.Todos.Contains(perfil))
            return BadRequest(new { erro = $"Perfil inválido: {perfil}." });

        var abertas = await aService.EtapasComAchadoAbertoAsync(alvoId);
        if (abertas.Count == 0)
            return BadRequest(new { erro = "Nenhum achado aberto neste alvo: não há o que retestar." });

        // O reteste respeita o perfil: etapa fora dele não roda (e não fecha achado).
        var etapas = abertas.Where(e => PerfilVarredura.Permite(perfil, e)).ToList();
        if (etapas.Count == 0)
            return BadRequest(new { erro = $"Os achados abertos são de etapas que o perfil {perfil} não executa ({string.Join(", ", abertas)}). Use um perfil mais amplo." });

        var runId = await aVarredura.IniciarAsync(new IniciarVarreduraForm
        {
            AlvoId = alvoId,
            ConfirmacaoExplicita = true,
            ConfirmouProducao = confirmouProducao,
            Perfil = perfil,
            Etapas = etapas,
        }, UsuarioId, User.FindFirst("papel")?.Value, "Reteste");
        return Accepted(new { runId, etapas });
    });
}
