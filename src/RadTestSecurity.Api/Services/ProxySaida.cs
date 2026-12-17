using System.Net;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Proxy residencial de saída (opcional) para TODO o tráfego de teste que o RadTest
/// faz contra o alvo (checagem, validação, SQLi lab, arquivos, prova, descoberta de
/// rotas e carga).
///
/// Para que serve: validar, com IPs de saída rotativos, se o rate limit POR IP do alvo
/// (ex.: o limite de tentativas de login do RadFrota) é contornável. Provedores de proxy
/// residencial trocam o IP de saída a cada conexão, então ligar isto é o equivalente a
/// atacar de várias máquinas — o teste que não dá para fazer da sua estação, que tem um IP só.
///
/// É um estado global em memória, atualizado no startup e quando o Admin salva na tela
/// de Configurações. A senha do proxy só existe aqui em claro (como a chave do JWT);
/// em repouso fica cifrada no banco.
///
/// Observações:
/// - <c>BypassProxyOnLocal = true</c>: alvos em localhost (o lab da própria API, o ZAP)
///   continuam saindo direto. Um proxy externo não alcança a sua localhost mesmo, e assim
///   o modo proxy não quebra os testes locais. Aponte o modo proxy para um alvo remoto
///   (homolog/produção autorizada) do RadFrota.
/// - Não altera nenhuma trava de alvo: Cliente continua bloqueado na varredura, só rotas
///   marcadas são atacadas, etc.
/// </summary>
public static class ProxySaida
{
    public sealed record Config(bool Habilitado, Uri? Url, string? Usuario, string? Senha);

    private static volatile Config _atual = new(false, null, null, null);

    /// <summary>Atualiza o estado global. <paramref name="aSenha"/> é a senha em claro (já descriptografada).</summary>
    public static void Definir(bool aHabilitado, string? aUrl, string? aUsuario, string? aSenha)
    {
        var url = NormalizarUrl(aUrl);
        _atual = new Config(aHabilitado && url != null, url, string.IsNullOrWhiteSpace(aUsuario) ? null : aUsuario, aSenha);
    }

    // Esquemas aceitos. socks4/4a/5 são suportados nativamente pelo SocketsHttpHandler
    // do .NET — é o que permite usar o Tor de graça (socks5://127.0.0.1:9050).
    private static readonly string[] _esquemas = ["http", "https", "socks5", "socks4a", "socks4"];

    /// <summary>Converte o texto em uma URL de proxy válida (http/https/socks), ou null.</summary>
    public static Uri? NormalizarUrl(string? aUrl)
    {
        if (string.IsNullOrWhiteSpace(aUrl)) return null;
        var texto = aUrl.Trim();
        if (!texto.Contains("://")) texto = "http://" + texto;   // "host:porta" vira "http://host:porta"
        return Uri.TryCreate(texto, UriKind.Absolute, out var uri)
               && _esquemas.Contains(uri.Scheme, StringComparer.OrdinalIgnoreCase)
            ? uri
            : null;
    }

    public static bool Ativo => _atual.Habilitado;

    /// <summary>Se o modo proxy estiver ligado, faz este handler sair pelo proxy. Idempotente e seguro em qualquer handler.</summary>
    public static void AplicarEm(HttpClientHandler aHandler)
    {
        var c = _atual;
        if (!c.Habilitado || c.Url is null) return;

        var proxy = new WebProxy(c.Url) { BypassProxyOnLocal = true };
        if (!string.IsNullOrEmpty(c.Usuario))
            proxy.Credentials = new NetworkCredential(c.Usuario, c.Senha ?? string.Empty);

        aHandler.Proxy = proxy;
        aHandler.UseProxy = true;
    }

    /// <summary>Cria um WebProxy a partir do estado atual, para um teste pontual. Null se não houver proxy válido.</summary>
    public static WebProxy? ProxyAtual()
    {
        var c = _atual;
        if (c.Url is null) return null;
        var proxy = new WebProxy(c.Url) { BypassProxyOnLocal = false };
        if (!string.IsNullOrEmpty(c.Usuario))
            proxy.Credentials = new NetworkCredential(c.Usuario, c.Senha ?? string.Empty);
        return proxy;
    }

    /// <summary>Estado atual mascarado, para a UI. Nunca devolve a senha.</summary>
    public static ProxyEstado Estado()
    {
        var c = _atual;
        return new ProxyEstado(c.Habilitado, c.Url?.ToString(), c.Usuario, !string.IsNullOrEmpty(c.Senha));
    }
}

public sealed record ProxyEstado(bool Habilitado, string? Url, string? Usuario, bool TemSenha);
