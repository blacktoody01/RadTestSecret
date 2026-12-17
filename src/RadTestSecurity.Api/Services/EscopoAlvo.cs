using System.Net;
using System.Net.Sockets;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Decide se um destino pode ser tocado. Bloqueia loopback, faixas privadas,
/// link-local e metadata da nuvem por padrão; o alvo pode liberar (PermitirPrivados).
/// </summary>
public static class EscopoAlvo
{
    private static readonly (string Cidr, string Motivo)[] _proibidas =
    [
        ("169.254.169.254/32", "metadata da nuvem"),
        ("169.254.0.0/16",     "link-local"),
        ("127.0.0.0/8",        "loopback"),
        ("10.0.0.0/8",         "privado"),
        ("172.16.0.0/12",      "privado"),
        ("192.168.0.0/16",     "privado"),
        ("::1/128",            "loopback IPv6"),
        ("fc00::/7",           "privado IPv6"),
        ("fe80::/10",          "link-local IPv6"),
    ];

    public sealed record Veredito(bool Permitido, string? Motivo);

    public static async Task<Veredito> ValidarAsync(Uri aDestino, RegrasEscopo aEscopo, CancellationToken aCt)
    {
        if (aDestino.Scheme is not ("http" or "https"))
            return new(false, $"esquema {aDestino.Scheme} não suportado");

        var host = aDestino.Host.ToLowerInvariant();
        var naLista = aEscopo.HostsPermitidos.Any(h =>
            host == h || host.EndsWith("." + h, StringComparison.OrdinalIgnoreCase));
        if (!naLista)
            return new(false, $"host {host} fora do escopo do alvo");

        if (aEscopo.PermitirPrivados) return new(true, null);

        // Resolve UMA vez e valida o IP de fato (mata DNS rebinding: o nome pode mudar de IP
        // entre a checagem de escopo e o connect, então revalidar o host não bastaria).
        IPAddress[] ips;
        if (IPAddress.TryParse(host, out var ipLiteral))
            ips = [ipLiteral];
        else
        {
            try { ips = await Dns.GetHostAddressesAsync(host, aCt); }
            catch (SocketException) { return new(false, $"DNS não resolveu {host}"); }
        }

        foreach (var ip in ips)
            foreach (var (cidr, motivo) in _proibidas)
                if (IPNetwork.TryParse(cidr, out var rede) && rede.Contains(ip))
                    return new(false, $"IP {ip} bloqueado ({motivo}); marque PermitirPrivados no alvo");

        return new(true, null);
    }

    /// <summary>Normaliza o host de uma URL cadastrada, para a lista de permitidos.</summary>
    public static string? HostDaUrl(string? aUrlBase)
    {
        if (string.IsNullOrWhiteSpace(aUrlBase)) return null;
        return Uri.TryCreate(aUrlBase, UriKind.Absolute, out var uri) ? uri.Host.ToLowerInvariant() : null;
    }
}
