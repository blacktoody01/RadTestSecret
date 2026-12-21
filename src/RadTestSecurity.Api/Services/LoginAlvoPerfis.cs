using System.Net.Http.Headers;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Bloco B: login por perfil (1 = credencial de laboratório, 2 = segundo perfil), na forma que o
/// ContextoExecucao pede. Por baixo usa o LoginAlvo estático existente, sem mudar a regra dele
/// (para na primeira recusa, respeita 429, modo-teste de homologação).
/// </summary>
public interface ILoginAlvoPerfis
{
    Task<Models.SessaoAlvo?> EntrarAsync(int aAlvoId, int aPerfil, CancellationToken aCt);
}

public sealed class LoginAlvoPerfis(
    IAlvoRepository aAlvoRepo,
    CredencialLabProtector aProtector,
    ILogger<LoginAlvoPerfis> aLogger) : ILoginAlvoPerfis
{
    public async Task<Models.SessaoAlvo?> EntrarAsync(int aAlvoId, int aPerfil, CancellationToken aCt)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        if (alvo == null) return null;

        var (usuario, senhaGravada) = aPerfil == 1
            ? (alvo.CredencialLabUsuario, alvo.CredencialLabSenhaHash)
            : (alvo.CredencialLab2Usuario, alvo.CredencialLab2SenhaHash);
        if (string.IsNullOrWhiteSpace(usuario) || string.IsNullOrWhiteSpace(senhaGravada)) return null;

        var senha = aProtector.Revelar(senhaGravada);
        if (senha == null) return null;

        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Sessao/1.0");

        try
        {
            var sessao = await LoginAlvo.EntrarAsync(http, alvo, usuario, senha, aLogger, aCt);
            return sessao == null ? null : SessaoHttp.Converter(sessao);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            aLogger.LogWarning("Login do perfil {Perfil} no alvo {Alvo} falhou: {Erro}", aPerfil, alvo.Nome, ex.GetBaseException().Message);
            return null;
        }
    }
}

/// <summary>Aplica a sessão do eixo na requisição: Authorization: Bearer ou Cookie.</summary>
public static class SessaoHttp
{
    public static void Aplicar(HttpRequestHeaders aHeaders, Models.SessaoAlvo aSessao)
    {
        if (!string.IsNullOrEmpty(aSessao.Token))
            aHeaders.Authorization = new AuthenticationHeaderValue("Bearer", aSessao.Token);
        if (aSessao.Cookies.Count > 0)
        {
            aHeaders.Remove("Cookie");
            aHeaders.TryAddWithoutValidation("Cookie", string.Join("; ", aSessao.Cookies.Select(c => $"{c.Key}={c.Value}")));
        }
    }

    /// <summary>Converte o SessaoAlvo antigo (Cabecalho/Valor) no record do bloco B.</summary>
    public static Models.SessaoAlvo Converter(Services.SessaoAlvo aAntiga)
    {
        if (aAntiga.Cabecalho.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
        {
            var token = aAntiga.Valor.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                ? aAntiga.Valor["Bearer ".Length..].Trim()
                : aAntiga.Valor;
            return new Models.SessaoAlvo(token, new Dictionary<string, string>());
        }

        var cookies = aAntiga.Valor.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(c => c.Split('=', 2))
            .Where(p => p.Length == 2 && p[0].Length > 0)
            .GroupBy(p => p[0])
            .ToDictionary(g => g.Key, g => g.Last()[1]);
        return new Models.SessaoAlvo(null, cookies);
    }
}
