using System.Text.Json;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

// ============================================================
// AUTH SERVICE
// ============================================================

public interface IAuthService
{
    Task<(bool Sucesso, string? Token, Usuario? Usuario, string? Erro)> LoginAsync(string aEmail, string aSenha);
}

public class AuthService(
    IUsuarioRepository aUsuarioRepo,
    IConfiguration aConfig,
    IHostEnvironment aAmbiente,
    ILogger<AuthService> aLogger) : IAuthService
{
    /// Hash BCrypt da senha inicial dos scripts de seed. Só vale em Development; a senha em si não fica no código.
    internal const string HashSenhaSeed = "$2a$11$u7gpwru1KUKiShZWoFfRL.d9K.fXOz3qxGU3LfwnrOB9TkBuTojZK";

    /// <summary>Lockout progressivo: 5 falhas → 1min, 10 → 5min, 20 → 30min. Abaixo de 5, não bloqueia.</summary>
    private static DateTime? CalcularBloqueio(int aTentativas) => aTentativas switch
    {
        >= 20 => DateTime.UtcNow.AddMinutes(30),
        >= 10 => DateTime.UtcNow.AddMinutes(5),
        >= 5  => DateTime.UtcNow.AddMinutes(1),
        _     => null,
    };

    public async Task<(bool Sucesso, string? Token, Usuario? Usuario, string? Erro)> LoginAsync(string aEmail, string aSenha)
    {
        try
        {
            var usuario = await aUsuarioRepo.BuscarPorEmailAsync((aEmail ?? "").Trim());

            if (usuario?.BloqueadoAte is { } bloqueadoAte && bloqueadoAte > DateTime.UtcNow)
            {
                var minutos = Math.Ceiling((bloqueadoAte - DateTime.UtcNow).TotalMinutes);
                return (false, null, null, $"Conta temporariamente bloqueada por excesso de tentativas. Tente de novo em {minutos:0} min.");
            }

            if (usuario == null || string.IsNullOrEmpty(aSenha) || !BCrypt.Net.BCrypt.Verify(aSenha, usuario.SenhaHash))
            {
                if (usuario != null)
                    await aUsuarioRepo.RegistrarLoginFalhoAsync(usuario.Id, CalcularBloqueio(usuario.TentativasFalhas + 1));
                return (false, null, null, "Credenciais inválidas.");
            }

            await aUsuarioRepo.RegistrarLoginOkAsync(usuario.Id);

            if (BCrypt.Net.BCrypt.Verify(aSenha, HashSenhaSeed))
            {
                if (!aAmbiente.IsDevelopment())
                {
                    aLogger.LogWarning("Login recusado: {Email} ainda usa a senha inicial do seed.", usuario.Email);
                    return (false, null, null,
                        "Esta conta ainda usa a senha inicial (pública nos scripts). Troque antes de usar fora do ambiente de desenvolvimento: " +
                        "gere o hash com tools/hash-senha e rode UPDATE Usuario SET SenhaHash = '<hash>' WHERE Email = '<email>'.");
                }
                aLogger.LogWarning("ATENÇÃO: {Email} usa a senha inicial do seed. Só é aceita em Development.", usuario.Email);
            }

            var token = GerarToken(usuario, aConfig);
            return (true, token, usuario, null);
        }
        catch (Microsoft.Data.SqlClient.SqlException)
        {
            return (false, null, null,
                "SQL Server (SQLTESTE2022) está parado. No Windows: services.msc → SQL Server (SQLTESTE2022) → Iniciar.");
        }
    }

    private static string GerarToken(Usuario aUsuario, IConfiguration aConfig)
    {
        var jwtSettings = aConfig.GetSection("JwtSettings");
        var secretKey = jwtSettings["SecretKey"]!;
        var issuer = jwtSettings["Issuer"]!;
        var audience = jwtSettings["Audience"]!;
        var expMinutos = int.Parse(jwtSettings["ExpiracaoMinutos"] ?? "480");

        var key = new Microsoft.IdentityModel.Tokens.SymmetricSecurityKey(
            System.Text.Encoding.UTF8.GetBytes(secretKey));
        var creds = new Microsoft.IdentityModel.Tokens.SigningCredentials(
            key, Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new System.Security.Claims.Claim("sub",   aUsuario.Id.ToString()),
            new System.Security.Claims.Claim("email", aUsuario.Email),
            new System.Security.Claims.Claim("nome",  aUsuario.Nome),
            new System.Security.Claims.Claim("papel", aUsuario.Papel),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, aUsuario.Papel),
            new System.Security.Claims.Claim("tv", aUsuario.TokenVersion.ToString()),
        };

        var jwt = new System.IdentityModel.Tokens.Jwt.JwtSecurityToken(
            issuer, audience, claims,
            expires: DateTime.UtcNow.AddMinutes(expMinutos),
            signingCredentials: creds);

        return new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().WriteToken(jwt);
    }
}

// ============================================================
// ALVO SERVICE
// ============================================================

public interface IAlvoService
{
    Task<List<Dtos.AlvoDto>> ListarAsync();
    Task<Dtos.AlvoDto?> BuscarPorIdAsync(int aId);
    Task<int> CriarAsync(Dtos.AlvoCreateDto aDto, int aUsuarioId);
    Task AtualizarAsync(int aId, Dtos.AlvoUpdateDto aDto);
    Task DesativarAsync(int aId);
    Task<int> AdicionarRotaAsync(int aAlvoId, Dtos.AlvoRotaCreateDto aDto);
    Task RemoverRotaAsync(int aRotaId);
    Task<List<Connectors.RotaConhecida>> ObterRotasConhecidas(string aConectorCodigo);
    Task<bool> TestarConexaoAsync(int aId);
    Task<Dtos.DescobertaRotasDto> DescobrirRotasAmbienteAsync(int aAlvoId);
    Task<Dtos.DescobertaRotasDto> ImportarRotasAsync(int aAlvoId, string aConteudo);
}

public class AlvoService(
    IAlvoRepository aAlvoRepo,
    Connectors.ConectorFactory aConectorFactory,
    RotaDiscoveryService aDiscovery,
    CredencialLabProtector aCredencialProtector) : IAlvoService
{
    public async Task<List<Dtos.AlvoDto>> ListarAsync()
    {
        var alvos = await aAlvoRepo.ListarAsync();
        return alvos.Select(MapAlvo).ToList();
    }

    public async Task<Dtos.AlvoDto?> BuscarPorIdAsync(int aId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aId);
        return alvo == null ? null : MapAlvo(alvo);
    }

    private static Dtos.AlvoDto MapAlvo(Alvo aAlvo) =>
        new(aAlvo.Id, aAlvo.Nome, aAlvo.CodigoInterno, aAlvo.UrlBase, aAlvo.Ambiente, aAlvo.Tipo,
            aAlvo.ConectorId, aAlvo.ConectorNav?.Nome ?? "", aAlvo.HealthPath, aAlvo.SwaggerUrl,
            aAlvo.AutorizadoParaCarga, aAlvo.RpsMaximo, aAlvo.Ativo, aAlvo.CriadoEm,
            aAlvo.Rotas.Select(r => new Dtos.AlvoRotaDto(
                r.Id, r.Metodo, r.Caminho, r.TipoRota, r.PermiteCarga, r.PermiteAtaque, r.Descricao)).ToList(),
            aAlvo.CredencialLabUsuario, !string.IsNullOrEmpty(aAlvo.CredencialLabSenhaHash),
            aAlvo.CredencialLab2Usuario, !string.IsNullOrEmpty(aAlvo.CredencialLab2SenhaHash),
            aAlvo.CredencialLab2Isolada);

    public async Task<int> CriarAsync(Dtos.AlvoCreateDto aDto, int aUsuarioId)
    {
        var alvo = new Alvo
        {
            Nome = aDto.Nome,
            // CodigoInterno é gerado pelo repositório (auto incremento 001, 002...)
            UrlBase = UrlAlvo.Normalizar(aDto.UrlBase),
            Ambiente = aDto.Ambiente,
            Tipo = aDto.Tipo,
            ConectorId = aDto.ConectorId,
            HealthPath = aDto.HealthPath,
            SwaggerUrl = aDto.SwaggerUrl,
            AutorizadoParaCarga = aDto.AutorizadoParaCarga,
            RpsMaximo = aDto.RpsMaximo,
            TokenAutorizacaoDono = aDto.TokenAutorizacaoDono,
            CredencialLabUsuario = aDto.CredencialLabUsuario,
            CredencialLabSenhaHash = !string.IsNullOrWhiteSpace(aDto.CredencialLabSenha)
                ? aCredencialProtector.Proteger(aDto.CredencialLabSenha)
                : null,
            CredencialLab2Usuario = string.IsNullOrWhiteSpace(aDto.CredencialLab2Usuario) ? null : aDto.CredencialLab2Usuario.Trim(),
            CredencialLab2SenhaHash = !string.IsNullOrWhiteSpace(aDto.CredencialLab2Senha)
                ? aCredencialProtector.Proteger(aDto.CredencialLab2Senha)
                : null,
            CredencialLab2Isolada = aDto.CredencialLab2Isolada,
            // Modo-teste de homologação: texto puro, sem criptografar (ver Alvo/ docs/modo-teste-homolog.md)
            ModoTesteHeaderNome = string.IsNullOrWhiteSpace(aDto.ModoTesteHeaderNome) ? null : aDto.ModoTesteHeaderNome.Trim(),
            ModoTesteToken = string.IsNullOrWhiteSpace(aDto.ModoTesteToken) ? null : aDto.ModoTesteToken.Trim(),
            CriadoPorId = aUsuarioId
        };
        return await aAlvoRepo.CriarAsync(alvo);
    }

    public async Task AtualizarAsync(int aId, Dtos.AlvoUpdateDto aDto)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aId)
            ?? throw new KeyNotFoundException($"Alvo {aId} não encontrado.");

        alvo.Nome = aDto.Nome;
        alvo.UrlBase = UrlAlvo.Normalizar(aDto.UrlBase);
        alvo.Ambiente = aDto.Ambiente;
        alvo.Tipo = aDto.Tipo;
        alvo.ConectorId = aDto.ConectorId;
        alvo.HealthPath = string.IsNullOrWhiteSpace(aDto.HealthPath) ? "/health" : aDto.HealthPath.Trim();
        alvo.SwaggerUrl = string.IsNullOrWhiteSpace(aDto.SwaggerUrl) ? null : aDto.SwaggerUrl.Trim();
        alvo.AutorizadoParaCarga = aDto.AutorizadoParaCarga;
        alvo.RpsMaximo = aDto.RpsMaximo;
        if (!string.IsNullOrWhiteSpace(aDto.TokenAutorizacaoDono))
            alvo.TokenAutorizacaoDono = aDto.TokenAutorizacaoDono;
        if (!string.IsNullOrWhiteSpace(aDto.CredencialLabUsuario))
            alvo.CredencialLabUsuario = aDto.CredencialLabUsuario;
        if (!string.IsNullOrWhiteSpace(aDto.CredencialLabSenha))
            alvo.CredencialLabSenhaHash = aCredencialProtector.Proteger(aDto.CredencialLabSenha);
        if (!string.IsNullOrWhiteSpace(aDto.CredencialLab2Usuario))
            alvo.CredencialLab2Usuario = aDto.CredencialLab2Usuario.Trim();
        if (!string.IsNullOrWhiteSpace(aDto.CredencialLab2Senha))
            alvo.CredencialLab2SenhaHash = aCredencialProtector.Proteger(aDto.CredencialLab2Senha);
        alvo.CredencialLab2Isolada = aDto.CredencialLab2Isolada;
        // Modo-teste de homologação (texto puro). Condicional como as credenciais: não reenviou => não apaga,
        // pois o token não volta no AlvoDto. Para limpar, use a migração/UI dedicada.
        if (!string.IsNullOrWhiteSpace(aDto.ModoTesteHeaderNome))
            alvo.ModoTesteHeaderNome = aDto.ModoTesteHeaderNome.Trim();
        if (!string.IsNullOrWhiteSpace(aDto.ModoTesteToken))
            alvo.ModoTesteToken = aDto.ModoTesteToken.Trim();

        await aAlvoRepo.AtualizarAsync(alvo);
    }

    public Task DesativarAsync(int aId) => aAlvoRepo.DesativarAsync(aId);

    public async Task<int> AdicionarRotaAsync(int aAlvoId, Dtos.AlvoRotaCreateDto aDto)
    {
        var rota = new AlvoRota
        {
            AlvoId = aAlvoId,
            Metodo = aDto.Metodo,
            Caminho = NormalizarCaminho(aDto.Caminho),
            TipoRota = aDto.TipoRota,
            PermiteCarga = aDto.PermiteCarga,
            PermiteAtaque = aDto.PermiteAtaque,
            Descricao = aDto.Descricao
        };

        // Mesma rota de novo (ex.: importar o conector duas vezes): devolve a que já existe
        var existente = (await aAlvoRepo.ListarRotasPorAlvoAsync(aAlvoId)).FirstOrDefault(r =>
            r.Metodo.Equals(rota.Metodo, StringComparison.OrdinalIgnoreCase)
            && r.Caminho.Equals(rota.Caminho, StringComparison.OrdinalIgnoreCase));
        if (existente != null) return existente.Id;

        return await aAlvoRepo.AdicionarRotaAsync(rota);
    }

    public Task RemoverRotaAsync(int aRotaId) => aAlvoRepo.RemoverRotaAsync(aRotaId);

    public Task<List<Connectors.RotaConhecida>> ObterRotasConhecidas(string aConectorCodigo)
    {
        var conector = aConectorFactory.Obter(aConectorCodigo);
        var rotas = conector?.ObterInfo().RotasConhecidas ?? [];
        return Task.FromResult(rotas);
    }

    public async Task<bool> TestarConexaoAsync(int aId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aId);
        if (alvo?.ConectorNav == null) return false;
        var conector = aConectorFactory.Obter(alvo.ConectorNav.Codigo);
        return conector != null && await conector.TestarConexaoAsync(alvo.UrlBase);
    }

    public async Task<Dtos.DescobertaRotasDto> DescobrirRotasAmbienteAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aAlvoId} não encontrado.");

        var (fonte, descobertas, mensagem, tentativas) = await aDiscovery.DescobrirAsync(alvo);

        // Contrato achado em outro endereço (API atrás do front): guarda no alvo, para DAST, SQLi Lab e fuzzing acharem também
        if (string.IsNullOrWhiteSpace(alvo.SwaggerUrl) && descobertas.Count > 0
            && fonte is not null && fonte.StartsWith("http", StringComparison.OrdinalIgnoreCase)
            && !fonte.StartsWith(alvo.UrlBase.TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase))
        {
            alvo.SwaggerUrl = fonte;
            await aAlvoRepo.AtualizarAsync(alvo);
            mensagem += $" Swagger URL do alvo preenchida com {fonte}.";
        }

        var existentes = alvo.Rotas;
        var novas = 0;
        var jaExistiam = 0;

        foreach (var dto in descobertas)
        {
            var existe = existentes.Any(r =>
                r.Metodo.Equals(dto.Metodo, StringComparison.OrdinalIgnoreCase)
                && r.Caminho.Equals(dto.Caminho, StringComparison.OrdinalIgnoreCase));
            if (existe)
            {
                jaExistiam++;
                continue;
            }

            await aAlvoRepo.AdicionarRotaAsync(new AlvoRota
            {
                AlvoId = alvo.Id,
                Metodo = dto.Metodo,
                Caminho = dto.Caminho,
                TipoRota = dto.TipoRota,
                PermiteCarga = dto.PermiteCarga,
                PermiteAtaque = dto.PermiteAtaque,
                Descricao = dto.Descricao
            });
            novas++;
        }

        var atualizado = await aAlvoRepo.BuscarPorIdAsync(aAlvoId) ?? alvo;
        return new Dtos.DescobertaRotasDto(
            alvo.Nome, alvo.Ambiente, alvo.UrlBase, fonte, novas, jaExistiam,
            atualizado.Rotas.Select(r => new Dtos.AlvoRotaDto(
                r.Id, r.Metodo, r.Caminho, r.TipoRota, r.PermiteCarga, r.PermiteAtaque, r.Descricao)).ToList(),
            mensagem, tentativas);
    }

    public async Task<Dtos.DescobertaRotasDto> ImportarRotasAsync(int aAlvoId, string aConteudo)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aAlvoId} não encontrado.");

        var host = Uri.TryCreate(alvo.UrlBase, UriKind.Absolute, out var u) ? u.Host : null;
        var candidatos = RotasDoFront.DeHar(aConteudo ?? "", host);

        var existentes = alvo.Rotas;
        int novas = 0, jaExistiam = 0;
        foreach (var c in candidatos)
        {
            var existe = existentes.Any(r =>
                r.Metodo.Equals(c.Metodo, StringComparison.OrdinalIgnoreCase)
                && r.Caminho.Equals(c.Caminho, StringComparison.OrdinalIgnoreCase));
            if (existe) { jaExistiam++; continue; }

            await AdicionarRotaAsync(aAlvoId, new Dtos.AlvoRotaCreateDto(
                c.Metodo, c.Caminho,
                EhRotaPublica(c.Caminho) ? "Publica" : "Autenticada",
                PermiteCarga: false, PermiteAtaque: false,
                Descricao: "Importado de HAR"));
            novas++;
        }

        var atualizado = await aAlvoRepo.BuscarPorIdAsync(aAlvoId) ?? alvo;
        var msg = candidatos.Count == 0
            ? "Não li nenhuma rota do HAR. Confira se é um .har válido e se o tráfego é do mesmo endereço do alvo."
            : $"{novas} nova(s), {jaExistiam} já existia(m) — de {candidatos.Count} rota(s) no HAR (host {host ?? "?"}). Marque \"Permite ataque\" nas que liberar.";
        return new Dtos.DescobertaRotasDto(
            alvo.Nome, alvo.Ambiente, alvo.UrlBase, "HAR (importado)", novas, jaExistiam,
            atualizado.Rotas.Select(r => new Dtos.AlvoRotaDto(
                r.Id, r.Metodo, r.Caminho, r.TipoRota, r.PermiteCarga, r.PermiteAtaque, r.Descricao)).ToList(),
            msg);
    }

    // Rota que normalmente não exige sessão (login, saúde, cadastro público). O resto entra como Autenticada.
    private static bool EhRotaPublica(string aCaminho) =>
        aCaminho == "/" ||
        new[] { "login", "signin", "sign-in", "entrar", "register", "signup", "sign-up", "cadastr", "health", "status", "public", "forgot", "reset" }
            .Any(p => aCaminho.Contains(p, StringComparison.OrdinalIgnoreCase));

    internal static string NormalizarCaminho(string? aCaminho)
    {
        var raw = (aCaminho ?? "").Trim();
        if (string.IsNullOrEmpty(raw)) return "/";
        if (Uri.TryCreate(raw, UriKind.Absolute, out var uri) && uri.Scheme.StartsWith("http"))
            raw = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
        if (!raw.StartsWith('/')) raw = "/" + raw;
        return raw;
    }
}

// ============================================================
// CHECK SERVICE
// ============================================================

public interface ICheckService
{
    Task<int> IniciarCheckagemAsync(Dtos.IniciarCheckagemDto aDto, int aUsuarioId);
    Task<Dtos.RunCheckagemDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunCheckagemDto>> ListarPorAlvoAsync(int aAlvoId);
}

public class CheckService(
    IAlvoRepository aAlvoRepo,
    IRunRepository aRunRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue) : ICheckService
{
    public async Task<int> IniciarCheckagemAsync(Dtos.IniciarCheckagemDto aDto, int aUsuarioId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        var run = new RunCheckagem
        {
            AlvoId = aDto.AlvoId,
            PlaybookId = aDto.PlaybookId,
            IniciadoPorId = aUsuarioId,
            Observacoes = aDto.Observacoes
        };
        var runId = await aRunRepo.CriarCheckagemAsync(run);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarCheckagem",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Checkagem",
            Detalhes = $"Playbook: {aDto.PlaybookId}"
        });

        await aJobQueue.EnqueueCheckagem(alvo.Id, runId);
        return runId;
    }

    public async Task<Dtos.RunCheckagemDto?> BuscarAsync(int aId)
    {
        var run = await aRunRepo.BuscarCheckagemAsync(aId);
        if (run == null) return null;

        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunCheckagemDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRunRepo.ListarCheckagensPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    private static Dtos.RunCheckagemDto MapToDto(RunCheckagem aRun, string aAlvoNome) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.PlaybookId, aRun.Status,
            aRun.Progresso, aRun.ScoreSeguranca, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Resultados.Select(r => new Dtos.ResultadoControleDto(
                r.Id, r.ControleCodigo, r.NomeControle, r.Categoria,
                r.Status, r.Detalhe, r.Evidencia, r.Recomendacao, r.DuracaoMs)).ToList());
}

// ============================================================
// DAST SERVICE
// ============================================================

public interface IDastService
{
    Task<int> IniciarDastAsync(Dtos.IniciarDastDto aDto, int aUsuarioId);
    Task<Dtos.RunDastDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunDastDto>> ListarPorAlvoAsync(int aAlvoId);
    Task<bool> CancelarAsync(int aId);
}

public class DastService(
    IAlvoRepository aAlvoRepo,
    IRunRepository aRunRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue,
    IAgressividadeGate aGate) : IDastService
{
    private static readonly HashSet<string> _vetoresPermitidos =
        ["SQLi", "XSS", "CSRF", "JWT", "IDOR", "BizLogic", "PathTraversal", "Misconfig"];

    public async Task<int> IniciarDastAsync(Dtos.IniciarDastDto aDto, int aUsuarioId)
    {
        if (!aDto.ConfirmacaoExplicita)
            throw new InvalidOperationException("Confirmação explícita obrigatória para scan DAST.");

        var vetoresValidos = aDto.Vetores.Where(v => _vetoresPermitidos.Contains(v)).ToList();
        if (!vetoresValidos.Any())
            throw new ArgumentException("Nenhum vetor válido selecionado.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        // Fase 9: DAST é a etapa mais ativa do catálogo (ZAP ataca de verdade). Sem perfil
        // explícito, um alvo em Cliente nasce em Passivo — que não permite Dast — então uma
        // chamada antiga (sem Perfil) contra um alvo Cliente passa a falhar aqui em vez de
        // atacar silenciosamente. Pra rodar DAST num Cliente é preciso mandar Perfil=Completo
        // de propósito, do mesmo jeito que Carga já exige ConfirmouProducao.
        var perfil = aDto.Perfil ?? aGate.PerfilPadrao(alvo.Ambiente);
        if (!aGate.Permite(perfil, "Dast"))
            throw new InvalidOperationException(
                $"Nível de agressividade '{perfil}' não permite Dast em {alvo.Nome} ({alvo.Ambiente}). " +
                "Informe Perfil=Completo explicitamente se isto for autorizado.");

        if (aDto.RotaIds is { Count: > 0 })
        {
            var idsDesteAlvo = aDto.RotaIds.Intersect(alvo.Rotas.Select(r => r.Id)).ToList();
            if (idsDesteAlvo.Count == 0)
                throw new InvalidOperationException(
                    $"Nenhuma das rotas selecionadas pertence a {alvo.Nome} ({alvo.Ambiente}).");
            await aAlvoRepo.MarcarPermiteAtaqueAsync(alvo.Id, idsDesteAlvo);
        }

        var rotasPermitidas = (aDto.RotaIds is { Count: > 0 }
            ? alvo.Rotas.Where(r => aDto.RotaIds.Contains(r.Id))
            : alvo.Rotas.Where(r => r.PermiteAtaque)).ToList();

        if (!rotasPermitidas.Any())
        {
            throw new InvalidOperationException(
                $"O alvo {alvo.Nome} ({alvo.Ambiente}) não tem rotas deste sistema marcadas para DAST. " +
                "Use «Descobrir rotas no ambiente» e selecione o que será explorado. " +
                "Não use o catálogo de outro produto.");
        }

        var run = new RunDast
        {
            AlvoId = aDto.AlvoId,
            IniciadoPorId = aUsuarioId,
            VetoresSolicitados = JsonSerializer.Serialize(vetoresValidos)
        };
        var runId = await aRunRepo.CriarDastAsync(run);
        var metadados = MetadadosReprodutibilidade.Capturar("Dast", runId);
        metadados.NivelAgressividade = perfil;
        await aRunRepo.RegistrarMetadadosAsync(metadados);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarDast",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Dast",
            Detalhes = $"Vetores: {string.Join(",", vetoresValidos)} | Modo: {aDto.Modo}"
        });

        await aJobQueue.EnqueueDast(alvo.Id, runId, vetoresValidos, aDto.Modo);
        return runId;
    }

    public async Task<Dtos.RunDastDto?> BuscarAsync(int aId)
    {
        var run = await aRunRepo.BuscarDastAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunDastDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRunRepo.ListarDastPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    public async Task<bool> CancelarAsync(int aId)
    {
        await aRunRepo.AtualizarProgressoDastAsync(aId, 0, "Cancelado");
        return true;
    }

    private static Dtos.RunDastDto MapToDto(RunDast aRun, string aAlvoNome)
    {
        var vetores = aRun.VetoresSolicitados != null
            ? JsonSerializer.Deserialize<List<string>>(aRun.VetoresSolicitados) ?? []
            : [];
        return new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.Status, aRun.Progresso,
            vetores, aRun.TotalAlertas, aRun.AlertasCritical, aRun.AlertasHigh,
            aRun.AlertasMedium, aRun.AlertasLow, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.RelatorioUrl,
            aRun.Alertas.Select(a => new Dtos.AlertaDastDto(
                a.Id, a.Nome, a.Categoria, a.Severidade, a.Url,
                a.Parametro, a.Evidencia, a.Solucao, a.Referencia, a.CweId)).ToList());
    }
}

// ============================================================
// CARGA SERVICE
// ============================================================

public interface ICargaService
{
    Task<int> IniciarCargaAsync(Dtos.IniciarCargaDto aDto, int aUsuarioId);
    Task<Dtos.RunCargaDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunCargaDto>> ListarPorAlvoAsync(int aAlvoId);
    Task<bool> CancelarAsync(int aId);
}

public class CargaService(
    IAlvoRepository aAlvoRepo,
    IRunRepository aRunRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue,
    IConfiguration aConfig) : ICargaService
{
    public async Task<int> IniciarCargaAsync(Dtos.IniciarCargaDto aDto, int aUsuarioId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        if (!alvo.AutorizadoParaCarga)
        {
            if (alvo.Ambiente == "Cliente")
                throw new InvalidOperationException(
                    $"{alvo.Nome} está em Cliente e não está marcado Autorizado para carga em Alvos.");
            if (!aDto.ConfirmacaoExplicita)
                throw new InvalidOperationException(
                    $"{alvo.Nome} ({alvo.Ambiente}) não está marcado Autorizado para carga. Confirme no diálogo.");
        }

        if (alvo.Ambiente == "Cliente" && !aDto.ConfirmouProducao)
            throw new InvalidOperationException(
                $"{alvo.Nome} está em Cliente: exige confirmação explícita e senha Master.");

        // Aplicar perfis
        var (vus, duracao, limiar) = aDto.Perfil switch
        {
            "Fumaca"  => (5, 60, 15m),
            "Homolog" => (50, 300, 15m),
            "Pico"    => (Math.Min(alvo.RpsMaximo, int.Parse(aConfig["Carga:VusMaximoGlobal"] ?? "100")), 600, 10m),
            "Custom"  => (aDto.VusCustom ?? 5, aDto.DuracaoSegundosCustom ?? 60, aDto.LimiarAbortErroCustom ?? 15m),
            _ => throw new ArgumentException("Perfil inválido.")
        };

        // Guardrail global
        var vusMax = int.Parse(aConfig["Carga:VusMaximoGlobal"] ?? "100");
        vus = Math.Min(vus, vusMax);

        var run = new RunCarga
        {
            AlvoId = aDto.AlvoId,
            Perfil = aDto.Perfil,
            VusConfigurado = vus,
            VusMaximo = vus,
            DuracaoSegundos = duracao,
            LimiarAbortErro = limiar,
            IniciadoPorId = aUsuarioId,
            ConfirmouProducao = aDto.ConfirmouProducao
        };
        var runId = await aRunRepo.CriarCargaAsync(run);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarCarga",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Carga",
            Detalhes = $"Perfil: {aDto.Perfil} | VUs: {vus} | Duração: {duracao}s"
        });

        await aJobQueue.EnqueueCarga(alvo.Id, runId);
        return runId;
    }

    public async Task<Dtos.RunCargaDto?> BuscarAsync(int aId)
    {
        var run = await aRunRepo.BuscarCargaAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunCargaDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRunRepo.ListarCargaPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    public async Task<bool> CancelarAsync(int aId)
    {
        await aRunRepo.AtualizarProgressoCargaAsync(aId, 0, "Cancelado");
        return true;
    }

    private static Dtos.RunCargaDto MapToDto(RunCarga aRun, string aAlvoNome) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.Perfil, aRun.Status, aRun.Progresso,
            aRun.VusMaximo, aRun.DuracaoSegundos, aRun.TotalRequests, aRun.TaxaErro,
            aRun.RpsMedio, aRun.LatenciaP50Ms, aRun.LatenciaP95Ms, aRun.LatenciaP99Ms,
            aRun.Abortado, aRun.MotivoAbort, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Amostras.Select(a => new Dtos.AmostraLatenciaDto(
                a.Segundo, a.P50Ms, a.P95Ms, a.P99Ms, a.Rps, a.TaxaErro)).ToList(),
            AnaliseCarga.FormatarDistribuicao(aRun.StatusCodesJson) is { Length: > 0 } d ? d : null);
}

// ============================================================
// JOB QUEUE SERVICE (coordenação de workers)
// ============================================================

public interface IValidacaoService
{
    Task<int> IniciarValidacaoAsync(Dtos.IniciarValidacaoDto aDto, int aUsuarioId);
    Task<Dtos.RunValidacaoDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunValidacaoDto>> ListarPorAlvoAsync(int aAlvoId);
}

public class ValidacaoService(
    IAlvoRepository aAlvoRepo,
    IRunRepository aRunRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue,
    Connectors.ConectorFactory aConectores) : IValidacaoService
{
    public async Task<int> IniciarValidacaoAsync(Dtos.IniciarValidacaoDto aDto, int aUsuarioId)
    {
        if (!aDto.ConfirmacaoExplicita)
            throw new InvalidOperationException("Confirmação explícita obrigatória para a validação inteligente.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        // A validação lê dados reais sem login e grava o que leu: só em sistemas nossos em teste
        if (alvo.Ambiente == "Cliente")
            throw new InvalidOperationException(
                "⛔ Validação Inteligente bloqueada para alvos em ambiente Cliente. Rode só em Dev ou Homolog.");

        var rotasPermitidas = alvo.Rotas.Where(r => r.PermiteAtaque).ToList();
        if (!rotasPermitidas.Any())
        {
            var catalogo = CatalogoConector(alvo, aConectores);
            if (!catalogo.Any())
                throw new InvalidOperationException(
                    $"O alvo {alvo.Nome} ({alvo.Ambiente}) não tem rotas deste sistema para validar. " +
                    "Descubra as rotas no ambiente (Alvos) e marque PermiteAtaque. Não use o catálogo de outro produto.");
        }

        var run = new RunValidacao
        {
            AlvoId = aDto.AlvoId,
            IniciadoPorId = aUsuarioId
        };
        var runId = await aRunRepo.CriarValidacaoAsync(run);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarValidacao",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Validacao",
            Detalhes = $"Rotas autorizadas: {(rotasPermitidas.Any() ? rotasPermitidas.Count : "catálogo do conector")} | Ambiente: {alvo.Ambiente}"
        });

        await aJobQueue.EnqueueValidacao(alvo.Id, runId);
        return runId;
    }

    public async Task<Dtos.RunValidacaoDto?> BuscarAsync(int aId)
    {
        var run = await aRunRepo.BuscarValidacaoAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunValidacaoDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRunRepo.ListarValidacaoPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    private static Dtos.RunValidacaoDto MapToDto(RunValidacao aRun, string aAlvoNome) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.Status, aRun.Progresso,
            aRun.TotalProvas, aRun.ConseguiuLer, aRun.ConseguiuGravar,
            aRun.Exposicoes, aRun.IndicadoresInjecao, aRun.ResumoNarrativa,
            aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Resultados.Select(r => new Dtos.ResultadoValidacaoDto(
                r.Id, r.TipoProva, r.Metodo, r.Rota, r.Conseguiu, r.StatusHttp,
                r.Detalhe, r.Evidencia, r.Recomendacao, r.Impacto)).ToList());

    internal static List<AlvoRota> CatalogoConector(Alvo aAlvo, Connectors.ConectorFactory aFactory)
    {
        var codigo = aAlvo.ConectorNav?.Codigo ?? "";
        var conector = aFactory.Obter(codigo);
        if (conector == null) return [];
        return conector.ObterInfo().RotasConhecidas
            .Where(r => r.PermiteAtaque || r.TipoRota == "Autenticada")
            .Select(r => new AlvoRota
            {
                Metodo = r.Metodo,
                Caminho = r.Caminho,
                TipoRota = r.TipoRota,
                PermiteAtaque = r.PermiteAtaque,
                Descricao = r.Descricao
            }).ToList();
    }
}

// ============================================================
// SQL INJECTION LAB SERVICE
// ============================================================

public interface ISqliLabService
{
    Task<int> IniciarSqliLabAsync(Dtos.IniciarSqliLabDto aDto, int aUsuarioId);
    Task<Dtos.RunSqliLabDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunSqliLabDto>> ListarPorAlvoAsync(int aAlvoId);
}

public class SqliLabService(
    IAlvoRepository aAlvoRepo,
    IRunRepository aRunRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue) : ISqliLabService
{
    public async Task<int> IniciarSqliLabAsync(Dtos.IniciarSqliLabDto aDto, int aUsuarioId)
    {
        if (!aDto.ConfirmacaoExplicita)
            throw new InvalidOperationException("Confirmação explícita obrigatória para o SQL Injection Lab.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        // ─── Regras de segurança por ambiente ───
        if (alvo.Ambiente == "Cliente")
            throw new InvalidOperationException(
                "⛔ SQL Injection Lab bloqueado para alvos em ambiente Cliente (produção). " +
                "Use apenas em Dev ou Homolog.");

        var modo = aDto.Modo?.Trim();
        if (modo != "Select" && modo != "Insert")
            throw new InvalidOperationException("Modo inválido. Valores aceitos: Select ou Insert.");

        if (modo == "Insert")
        {
            if (alvo.Ambiente != "Dev")
                throw new InvalidOperationException(
                    "⛔ Modo INSERT bloqueado fora do ambiente Dev. " +
                    "Homolog permite apenas modo SELECT (leitura).");

            if (!aDto.ConfirmouGravacao)
                throw new InvalidOperationException(
                    "O modo INSERT requer dupla confirmação. " +
                    "Marque 'ConfirmouGravacao' para prosseguir.");
        }

        var rotasPermitidas = alvo.Rotas.Where(r => r.PermiteAtaque).ToList();
        if (!rotasPermitidas.Any())
            throw new InvalidOperationException(
                $"O alvo {alvo.Nome} não tem rotas com PermiteAtaque=true. " +
                "Cadastre rotas no módulo Alvos e habilite PermiteAtaque.");

        var run = new RunSqliLab
        {
            AlvoId = aDto.AlvoId,
            Modo = modo,
            IniciadoPorId = aUsuarioId
        };
        var runId = await aRunRepo.CriarSqliLabAsync(run);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarSqliLab",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "SqliLab",
            Detalhes = $"Modo: {modo} | Rotas: {rotasPermitidas.Count} | Ambiente: {alvo.Ambiente}"
        });

        await aJobQueue.EnqueueSqliLab(alvo.Id, runId);
        return runId;
    }

    public async Task<Dtos.RunSqliLabDto?> BuscarAsync(int aId)
    {
        var run = await aRunRepo.BuscarSqliLabAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunSqliLabDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRunRepo.ListarSqliLabPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    private static Dtos.RunSqliLabDto MapToDto(RunSqliLab aRun, string aAlvoNome) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.Modo, aRun.Status, aRun.Progresso,
            aRun.TotalTentativas, aRun.Vulneraveis, aRun.Seguros, aRun.Erros,
            aRun.ResumoNarrativa, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Resultados.Select(r => new Dtos.ResultadoSqliLabDto(
                r.Id, r.Categoria, r.Metodo, r.Rota, r.Parametro, r.Payload,
                r.Conseguiu, r.StatusHttp, r.TempoRespostaMs,
                r.Detalhe, r.Evidencia, r.Recomendacao, r.Impacto)).ToList());
}

public interface IJobQueueService
{
    Task EnqueueCheckagem(int aAlvoId, int aRunId);
    Task EnqueueDast(int aAlvoId, int aRunId, List<string> aVetores, string aModo);
    Task EnqueueCarga(int aAlvoId, int aRunId);
    Task EnqueueValidacao(int aAlvoId, int aRunId);
    Task EnqueueSqliLab(int aAlvoId, int aRunId);
    Task EnqueueArquivos(int aAlvoId, int aRunId);
    Task EnqueueVarredura(int aAlvoId, int aRunId);
}

/// <summary>
/// Fachada entre os services de domínio e a fila persistida (fase 1): cada chamada cria uma
/// linha em dbo.Job, que os JobWorkerBase (um por Tipo) reservam com lease em vez de uma
/// fila em memória.
/// </summary>
public class JobQueueService(IJobQueue aFila) : IJobQueueService
{
    public Task EnqueueCheckagem(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.Check, aAlvoId, aRunId, null, 5, CancellationToken.None);
    public Task EnqueueDast(int aAlvoId, int aRunId, List<string> aVetores, string aModo) =>
        aFila.EnfileirarAsync(TipoJob.Dast, aAlvoId, aRunId,
            new Workers.DastPayload(aVetores, aModo), 5, CancellationToken.None);
    public Task EnqueueCarga(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.Carga, aAlvoId, aRunId, null, 5, CancellationToken.None);
    public Task EnqueueValidacao(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.Validacao, aAlvoId, aRunId, null, 5, CancellationToken.None);
    public Task EnqueueSqliLab(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.SqliLab, aAlvoId, aRunId, null, 5, CancellationToken.None);
    public Task EnqueueArquivos(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.Arquivos, aAlvoId, aRunId, null, 5, CancellationToken.None);
    public Task EnqueueVarredura(int aAlvoId, int aRunId) =>
        aFila.EnfileirarAsync(TipoJob.Varredura, aAlvoId, aRunId, null, 5, CancellationToken.None);
}
