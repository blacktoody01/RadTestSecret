using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Normaliza a URL base de um alvo para que os testes cheguem aos caminhos reais do servidor.
/// A ferramenta monta cada teste como UrlBase + caminho; se a URL cadastrada trouxer um "?redirect=..."
/// ou terminar na página de login (ex.: https://host/login?redirect=%2Fadmin), os testes caem dentro do
/// parâmetro e nunca saem da tela de login. Aqui tiramos a query, o fragmento e uma página de login no fim,
/// deixando o endereço do servidor (ex.: https://host).
/// </summary>
public static partial class UrlAlvo
{
    [GeneratedRegex(@"/(?:login|signin|sign-in|entrar|logon|acesso|account/login|auth/login|auth)/?$", RegexOptions.IgnoreCase)]
    private static partial Regex PaginaDeLogin();

    public static string Normalizar(string? aUrl)
    {
        var bruto = (aUrl ?? "").Trim();
        if (bruto.Length == 0) return "";

        // Sem esquema não dá para interpretar com segurança: só limpa o fim.
        if (!Uri.TryCreate(bruto, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
            return bruto.TrimEnd('/');

        // esquema + host + porta + caminho, SEM query e SEM fragmento
        var caminho = uri.AbsolutePath;
        // tira uma página de login no fim do caminho (a parte útil é o servidor, não a tela de entrada)
        caminho = PaginaDeLogin().Replace(caminho, "");
        var semBarra = caminho.TrimEnd('/');

        return (uri.GetLeftPart(UriPartial.Authority) + semBarra).TrimEnd('/');
    }
}
