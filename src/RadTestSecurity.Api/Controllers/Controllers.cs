using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Controllers;

// ============================================================
// AUTH CONTROLLER
// ============================================================

[ApiController]
[Route("api/auth")]
public class AuthController(IAuthService aAuthService) : BaseController
{
    [HttpPost("login")]
    [Microsoft.AspNetCore.RateLimiting.EnableRateLimiting("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequestDto aDto)
    {
        var (sucesso, token, usuario, erro) = await aAuthService.LoginAsync(aDto.Email, aDto.Senha);
        if (!sucesso || usuario == null)
        {
            if (erro != null && erro.Contains("SQL Server", StringComparison.OrdinalIgnoreCase))
                return StatusCode(503, new { erro });
            return Unauthorized(new { erro });
        }

        var exp = DateTime.UtcNow.AddHours(8);
        return Ok(new LoginResponseDto(token!, usuario.Nome, usuario.Email, usuario.Papel, exp));
    }

    [HttpGet("me")]
    [Authorize]
    public IActionResult Me()
    {
        var id    = User.FindFirst("sub")?.Value;
        var email = User.FindFirst("email")?.Value;
        var papel = User.FindFirst("papel")?.Value;
        var nome  = User.FindFirst("nome")?.Value;
        return Ok(new { id, email, papel, nome });
    }
}

// ============================================================
// ALVO CONTROLLER
// ============================================================

[ApiController]
[Route("api/alvos")]
[Authorize]
public class AlvoController(
    IAlvoService aAlvoService,
    IAlvoRepository aAlvoRepo) : BaseController
{
    [HttpGet]
    public async Task<IActionResult> Listar() =>
        Ok(await aAlvoService.ListarAsync());

    /// Prévia do código que o próximo alvo vai receber (o definitivo é dado ao salvar).
    [HttpGet("proximo-codigo")]
    public async Task<IActionResult> ProximoCodigo() =>
        Ok(new { codigo = await aAlvoRepo.ProximoCodigoAsync() });

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var alvo = await aAlvoService.BuscarPorIdAsync(id);
        return alvo == null ? NotFound() : Ok(alvo);
    }

    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Criar([FromBody] AlvoCreateDto aDto)
    {
        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        var id = await aAlvoService.CriarAsync(aDto, usuarioId);
        var codigo = (await aAlvoRepo.BuscarPorIdAsync(id))?.CodigoInterno;
        return CreatedAtAction(nameof(Buscar), new { id }, new { id, codigoInterno = codigo });
    }

    [HttpPut("{id:int}")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Atualizar(int id, [FromBody] AlvoUpdateDto aDto)
    {
        try
        {
            await aAlvoService.AtualizarAsync(id, aDto);
            return NoContent();
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
        catch (Exception ex)
        {
            return BadRequest(new { erro = ex.GetBaseException().Message });
        }
    }

    [HttpDelete("{id:int}")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> Desativar(int id)
    {
        await aAlvoService.DesativarAsync(id);
        return NoContent();
    }

    [HttpPost("{id:int}/rotas")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> AdicionarRota(int id, [FromBody] AlvoRotaCreateDto aDto)
    {
        var rotaId = await aAlvoService.AdicionarRotaAsync(id, aDto);
        return Ok(new { id = rotaId });
    }

    [HttpDelete("{id:int}/rotas/{rotaId:int}")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> RemoverRota(int id, int rotaId)
    {
        await aAlvoService.RemoverRotaAsync(rotaId);
        return NoContent();
    }

    [HttpGet("{id:int}/testar-conexao")]
    public async Task<IActionResult> TestarConexao(int id)
    {
        var ok = await aAlvoService.TestarConexaoAsync(id);
        return Ok(new { conectado = ok });
    }

    [HttpGet("conectores")]
    public async Task<IActionResult> ListarConectores()
    {
        var conectores = await aAlvoRepo.ListarConectoresAsync();
        return Ok(conectores.Select(c => new { c.Id, c.Codigo, c.Nome, c.Descricao }));
    }

    [HttpGet("conectores/{codigo}/rotas-conhecidas")]
    public async Task<IActionResult> RotasConhecidas(string codigo)
    {
        var rotas = await aAlvoService.ObterRotasConhecidas(codigo);
        return Ok(rotas);
    }

    [HttpPost("{id:int}/descobrir-rotas")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> DescobrirRotas(int id)
    {
        try
        {
            var result = await aAlvoService.DescobrirRotasAmbienteAsync(id);
            return Ok(result);
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
        catch (Exception ex)
        {
            return BadRequest(new { erro = ex.GetBaseException().Message });
        }
    }

    [HttpPost("{id:int}/importar-rotas")]
    [Authorize(Roles = "Analista,Admin")]
    [RequestSizeLimit(64_000_000)]   // HAR de uma sessão pode ter dezenas de MB
    public async Task<IActionResult> ImportarRotas(int id, [FromBody] ImportarRotasDto aDto)
    {
        try
        {
            return Ok(await aAlvoService.ImportarRotasAsync(id, aDto.Conteudo));
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
        catch (Exception ex)
        {
            return BadRequest(new { erro = ex.GetBaseException().Message });
        }
    }
}

// ============================================================
// CHECKAGEM CONTROLLER
// ============================================================

[ApiController]
[Route("api/checkagens")]
[Authorize]
public class CheckagemController(ICheckService aCheckService) : BaseController
{
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Iniciar([FromBody] IniciarCheckagemDto aDto)
    {
        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        var runId = await aCheckService.IniciarCheckagemAsync(aDto, usuarioId);
        return Accepted(new { runId });
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aCheckService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aCheckService.ListarPorAlvoAsync(alvoId));
}

// ============================================================
// DAST CONTROLLER
// ============================================================

[ApiController]
[Route("api/dast")]
[Authorize]
public class DastController(IDastService aDastService) : BaseController
{
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Iniciar([FromBody] IniciarDastDto aDto)
    {
        if (!aDto.ConfirmacaoExplicita)
            return BadRequest(new { erro = "Confirmação explícita obrigatória para scan DAST." });

        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        try
        {
            var runId = await aDastService.IniciarDastAsync(aDto, usuarioId);
            return Accepted(new { runId });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aDastService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aDastService.ListarPorAlvoAsync(alvoId));

    [HttpDelete("{id:int}/cancelar")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Cancelar(int id)
    {
        await aDastService.CancelarAsync(id);
        return Ok(new { cancelado = true });
    }
}

// ============================================================
// CARGA CONTROLLER
// ============================================================

[ApiController]
[Route("api/carga")]
[Authorize]
public class CargaController(ICargaService aCargaService) : BaseController
{
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Iniciar([FromBody] IniciarCargaDto aDto)
    {
        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        try
        {
            var runId = await aCargaService.IniciarCargaAsync(aDto, usuarioId);
            return Accepted(new { runId });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aCargaService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aCargaService.ListarPorAlvoAsync(alvoId));

    [HttpDelete("{id:int}/cancelar")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Cancelar(int id)
    {
        await aCargaService.CancelarAsync(id);
        return Ok(new { cancelado = true });
    }
}

// ============================================================
// PROVA NO NAVEGADOR (headers + GET sem token)
// ============================================================

[ApiController]
[Route("api/provas")]
[Authorize]
public class ProvaNavegadorController(IProvaNavegadorService aProvaService) : BaseController
{
    [HttpPost("navegador")]
    [Authorize(Roles = "Analista,Admin,Viewer")]
    public async Task<IActionResult> Executar([FromBody] ExecutarProvaDto aDto)
    {
        try
        {
            var prova = await aProvaService.ExecutarAsync(aDto.AlvoId);
            return Ok(prova);
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
    }
}

// ============================================================
// VALIDAÇÃO INTELIGENTE CONTROLLER
// ============================================================

[ApiController]
[Route("api/validacoes")]
[Authorize]
public class ValidacaoController(IValidacaoService aValidacaoService) : BaseController
{
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Iniciar([FromBody] IniciarValidacaoDto aDto)
    {
        if (!aDto.ConfirmacaoExplicita)
            return BadRequest(new { erro = "Confirmação explícita obrigatória para a validação inteligente." });

        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        try
        {
            var runId = await aValidacaoService.IniciarValidacaoAsync(aDto, usuarioId);
            return Accepted(new { runId });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aValidacaoService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aValidacaoService.ListarPorAlvoAsync(alvoId));
}

// ============================================================
// DASHBOARD CONTROLLER
// ============================================================

[ApiController]
[Route("api/dashboard")]
[Authorize]
public class DashboardController(IRunRepository aRunRepo) : BaseController
{
    [HttpGet]
    public async Task<IActionResult> ObterDashboard([FromQuery] int? alvoId)
    {
        var ultimos = await aRunRepo.ListarHistoricoAsync(alvoId, 8);
        var dastRecentes = ultimos.Where(j => j.Tipo == "Dast").ToList();
        return Ok(new DashboardDto(
            ScoreSegurancaAtual: null,
            ScorePerformanceAtual: null,
            UltimosJobs: ultimos.Select(j => new UltimoJobDto(
                j.Id, j.Tipo, j.AlvoNome, j.Status, j.IniciadoEm, j.Resumo)).ToList(),
            AlertasAbertos: dastRecentes.Count,
            AlertasCritical: 0,
            AlertasHigh: 0));
    }
}

// ============================================================
// HISTÓRICO CONTROLLER
// ============================================================

[ApiController]
[Route("api/historico")]
[Authorize]
public class HistoricoController(IRunRepository aRunRepo) : BaseController
{
    [HttpGet]
    public async Task<IActionResult> Listar([FromQuery] int? alvoId, [FromQuery] int limite = 100) =>
        Ok((await aRunRepo.ListarHistoricoAsync(alvoId, limite))
            .Select(j => new HistoricoJobDto(
                j.Id, j.AlvoId, j.AlvoNome, j.Tipo, j.Status, j.Progresso,
                j.IniciadoEm, j.ConcluidoEm, j.Resumo)));

    [HttpGet("export")]
    public async Task<IActionResult> ExportarCsv([FromQuery] int? alvoId)
    {
        var jobs = await aRunRepo.ListarHistoricoAsync(alvoId, 500);
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("Id;Tipo;Alvo;Status;Progresso;IniciadoEm;ConcluidoEm;Resumo");
        foreach (var j in jobs)
        {
            sb.AppendLine(string.Join(';',
                j.Id, j.Tipo, j.AlvoNome, j.Status, j.Progresso,
                j.IniciadoEm.ToString("yyyy-MM-dd HH:mm:ss"),
                j.ConcluidoEm?.ToString("yyyy-MM-dd HH:mm:ss") ?? "",
                (j.Resumo ?? "").Replace(';', ',')));
        }

        var bytes = System.Text.Encoding.UTF8.GetPreamble()
            .Concat(System.Text.Encoding.UTF8.GetBytes(sb.ToString()))
            .ToArray();
        return File(bytes, "text/csv; charset=utf-8", $"historico-rad-{DateTime.UtcNow:yyyyMMdd}.csv");
    }
}

// ============================================================
// PLAYBOOK CONTROLLER
// ============================================================

[ApiController]
[Route("api/playbooks")]
[Authorize]
public class PlaybookController(IPlaybookRepository aPlaybookRepo) : BaseController
{
    [HttpGet]
    public async Task<IActionResult> Listar()
    {
        var playbooks = await aPlaybookRepo.ListarAsync();
        return Ok(playbooks.Select(Map));
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var playbook = await aPlaybookRepo.BuscarPorIdAsync(id);
        return playbook == null ? NotFound() : Ok(Map(playbook));
    }

    private static PlaybookDto Map(Playbook aPb) =>
        new(aPb.Id, aPb.Nome, aPb.Descricao, aPb.TipoApp,
            aPb.Controles.Select(c => new PlaybookControleDto(
                c.Id, c.ControleCodigo, c.Nome, c.Categoria,
                c.Descricao, c.Severidade, c.Habilitado, c.Ordem)).ToList());
}

// ============================================================
// CONFIGURAÇÃO CONTROLLER
// ============================================================

[ApiController]
[Route("api/configuracoes")]
[Authorize]
public class ConfiguracaoController(
    IConfiguracaoRepository aConfigRepo,
    CredencialLabProtector aProtector,
    IConfiguration aConfig,
    ILogger<ConfiguracaoController> aLogger) : BaseController
{
    [HttpGet]
    public async Task<IActionResult> Listar()
    {
        var items = await aConfigRepo.ListarAsync();
        return Ok(items.Select(c => new ConfiguracaoDto(c.Chave, c.Valor, c.Descricao)));
    }

    [HttpPut("{chave}")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> Alterar(string chave, [FromBody] AlterarConfiguracaoDto aDto)
    {
        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        await aConfigRepo.AlterarAsync(chave, aDto.Valor, usuarioId);
        return NoContent();
    }

    // ---- Proxy residencial de saída (modo de teste de rate limit por IP) ----

    /// <summary>Estado atual do proxy de saída (mascarado: nunca devolve a senha).</summary>
    [HttpGet("proxy")]
    public IActionResult ObterProxy()
    {
        var e = ProxySaida.Estado();
        return Ok(new ProxySaidaDto(e.Habilitado, e.Url, e.Usuario, e.TemSenha));
    }

    /// <summary>Salva o proxy de saída e recarrega o estado global. Senha ausente mantém a atual.</summary>
    [HttpPut("proxy")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> SalvarProxy([FromBody] SalvarProxySaidaDto aDto)
    {
        if (aDto.Habilitado && ProxySaida.NormalizarUrl(aDto.Url) is null)
            return BadRequest(new { erro = "Informe uma URL de proxy válida (ex.: http://gateway.provedor.com:8000) para ligar o modo proxy." });

        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);

        // null = mantém a senha atual; "" = apaga; outra = cifra e troca.
        string? senhaCifrada = aDto.Senha switch
        {
            null => null,
            "" => "",
            var s => aProtector.Proteger(s),
        };
        await aConfigRepo.SalvarProxyAsync(aDto.Habilitado, aDto.Url?.Trim(), string.IsNullOrWhiteSpace(aDto.Usuario) ? null : aDto.Usuario?.Trim(), senhaCifrada, usuarioId);

        // Recarrega do banco para refletir a senha efetiva (trocada ou mantida).
        var salvo = await aConfigRepo.ObterProxyAsync();
        if (salvo != null)
            ProxySaida.Definir(salvo.Habilitado, salvo.Url, salvo.Usuario, aProtector.Revelar(salvo.SenhaCifrada));

        var e = ProxySaida.Estado();
        return Ok(new ProxySaidaDto(e.Habilitado, e.Url, e.Usuario, e.TemSenha));
    }

    /// <summary>
    /// Testa o proxy de saída: faz UMA requisição por ele a um eco de IP e devolve o IP visto.
    /// Repita para confirmar que o IP de saída roda — é o que derruba o rate limit por IP.
    /// </summary>
    [HttpPost("proxy/teste")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> TestarProxy(CancellationToken aCt)
    {
        var proxy = ProxySaida.ProxyAtual();
        if (proxy is null)
            return BadRequest(new { erro = "Nenhum proxy configurado. Informe a URL do proxy e salve antes de testar." });

        var urlEco = aConfig["ProxySaida:UrlEcoIp"] ?? "https://api.ipify.org?format=json";
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            using var handler = new HttpClientHandler { Proxy = proxy, UseProxy = true };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-ProxyTeste/1.0");
            var resp = await http.GetAsync(urlEco, aCt);
            var corpo = await resp.Content.ReadAsStringAsync(aCt);
            sw.Stop();

            // api.ipify devolve {"ip":"..."} ; outros ecos podem devolver o IP cru.
            var ip = System.Text.RegularExpressions.Regex.Match(corpo, @"(\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}") is { Success: true } m
                ? m.Value : corpo.Trim();

            return Ok(new TesteProxyDto(resp.IsSuccessStatusCode, (int)resp.StatusCode,
                string.IsNullOrWhiteSpace(ip) ? null : ip, null, sw.ElapsedMilliseconds));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            sw.Stop();
            aLogger.LogWarning(ex, "Teste do proxy de saída falhou");
            return Ok(new TesteProxyDto(false, null, null, ex.GetBaseException().Message, sw.ElapsedMilliseconds));
        }
    }
}

// ============================================================
// SQL INJECTION LAB CONTROLLER
// ============================================================

[ApiController]
[Route("api/sqli-lab")]
[Authorize]
public class SqliLabController(ISqliLabService aSqliLabService) : BaseController
{
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Iniciar([FromBody] IniciarSqliLabDto aDto)
    {
        if (!aDto.ConfirmacaoExplicita)
            return BadRequest(new { erro = "Confirmação explícita obrigatória para o SQL Injection Lab." });

        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        try
        {
            var runId = await aSqliLabService.IniciarSqliLabAsync(aDto, usuarioId);
            return Accepted(new { runId });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aSqliLabService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aSqliLabService.ListarPorAlvoAsync(alvoId));
}

// ============================================================
// ARQUIVOS SENSÍVEIS CONTROLLER
// ============================================================

[ApiController]
[Route("api/arquivos")]
[Authorize]
public class ArquivosController(IArquivosService aArquivosService) : BaseController
{
    /// <summary>multipart/form-data: campos do formulário + .zip opcional da pasta de publicação.</summary>
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    [RequestSizeLimit(ArquivosService.MaxBytesZip + 1024 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = ArquivosService.MaxBytesZip + 1024 * 1024)]
    public async Task<IActionResult> Iniciar([FromForm] IniciarArquivosForm aForm)
    {
        var usuarioId = int.Parse(User.FindFirst("sub")!.Value);
        var papel = User.FindFirst("papel")?.Value;
        try
        {
            var runId = await aArquivosService.IniciarAsync(aForm, usuarioId, papel);
            return Accepted(new { runId });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { erro = ex.Message });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { erro = ex.Message });
        }
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aArquivosService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aArquivosService.ListarPorAlvoAsync(alvoId));

    /// <summary>Para a tela: pastas liberadas e a última pasta usada neste alvo.</summary>
    [HttpGet("alvo/{alvoId:int}/opcoes")]
    public async Task<IActionResult> Opcoes(int alvoId) => Ok(new
    {
        pastasPermitidas = aArquivosService.PastasPermitidas,
        ultimaPasta = await aArquivosService.UltimaPastaAsync(alvoId),
    });
}

// ============================================================
// VARREDURA PRÉ-PRODUÇÃO CONTROLLER
// ============================================================

[ApiController]
[Route("api/varreduras")]
[Authorize]
public class VarreduraController(IVarreduraService aVarreduraService) : BaseController
{
    private int UsuarioId => int.Parse(User.FindFirst("sub")!.Value);

    private async Task<IActionResult> Tratar(Func<Task<IActionResult>> aAcao)
    {
        try { return await aAcao(); }
        catch (InvalidOperationException ex) { return BadRequest(new { erro = ex.Message }); }
        catch (KeyNotFoundException ex) { return NotFound(new { erro = ex.Message }); }
    }

    /// <summary>multipart/form-data: alvoId, versao, confirmacaoExplicita, caminhoCodigo ou zip (opcionais).</summary>
    [HttpPost]
    [Authorize(Roles = "Analista,Admin")]
    [RequestSizeLimit(ArquivosService.MaxBytesZip + 1024 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = ArquivosService.MaxBytesZip + 1024 * 1024)]
    public Task<IActionResult> Iniciar([FromForm] IniciarVarreduraForm aForm) => Tratar(async () =>
        Accepted(new { runId = await aVarreduraService.IniciarAsync(aForm, UsuarioId, User.FindFirst("papel")?.Value) }));

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Buscar(int id)
    {
        var run = await aVarreduraService.BuscarAsync(id);
        return run == null ? NotFound() : Ok(run);
    }

    [HttpGet("alvo/{alvoId:int}")]
    public async Task<IActionResult> ListarPorAlvo(int alvoId) =>
        Ok(await aVarreduraService.ListarPorAlvoAsync(alvoId));

    [HttpDelete("{id:int}/cancelar")]
    [Authorize(Roles = "Analista,Admin")]
    public async Task<IActionResult> Cancelar(int id) =>
        await aVarreduraService.CancelarAsync(id, UsuarioId) ? Ok() : BadRequest(new { erro = "A varredura não está em andamento." });

    // ─── Política ───────────────────────────────────────────────

    [HttpGet("politica")]
    public Task<IActionResult> Politica() => Tratar(async () => Ok(await aVarreduraService.PoliticaPadraoAsync()));

    [HttpPut("politica")]
    [Authorize(Roles = "Admin")]
    public Task<IActionResult> AtualizarPolitica([FromBody] PoliticaVarredura aPolitica) => Tratar(async () =>
    {
        await aVarreduraService.AtualizarPoliticaAsync(aPolitica, UsuarioId);
        return Ok(await aVarreduraService.PoliticaPadraoAsync());
    });

    // ─── Exceções (aceite de risco) ─────────────────────────────

    [HttpGet("alvo/{alvoId:int}/excecoes")]
    public async Task<IActionResult> Excecoes(int alvoId) =>
        Ok(await aVarreduraService.ListarExcecoesAsync(alvoId));

    [HttpPost("excecoes")]
    [Authorize(Roles = "Admin")]
    public Task<IActionResult> CriarExcecao([FromBody] CriarExcecaoDto aDto) => Tratar(async () =>
        Ok(new { id = await aVarreduraService.CriarExcecaoAsync(aDto, UsuarioId) }));

    [HttpDelete("excecoes/{id:int}")]
    [Authorize(Roles = "Admin")]
    public async Task<IActionResult> RevogarExcecao(int id) =>
        await aVarreduraService.RevogarExcecaoAsync(id, UsuarioId) ? Ok() : NotFound();
}

// ============================================================
// HEALTH CONTROLLER
// ============================================================

[ApiController]
[Route("health")]
public class HealthController : BaseController
{
    [HttpGet]
    [AllowAnonymous]
    public IActionResult Get() => Ok(new
    {
        status = "Healthy",
        app = "RAD RadTestSecurity",
        versao = "1.0.0",
        utc = DateTime.UtcNow
    });
}
