using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace RadTestSecurity.Api.Recon;

public record ResultadoTls(
    bool Conectou, bool CertificadoValido, bool Expirado, bool AutoAssinado, bool HostIncorreto,
    string? Emissor, string? ValidoAte, List<string> VersoesAceitas, string? Cifra);

public static class AnaliseTls
{
    private static readonly (string Nome, SslProtocols Protocolo)[] _versoes =
    [
        ("TLS 1.0", SslProtocols.Tls),
        ("TLS 1.1", SslProtocols.Tls11),
        ("TLS 1.2", SslProtocols.Tls12),
        ("TLS 1.3", SslProtocols.Tls13),
    ];

    public static async Task<ResultadoTls> AnalisarAsync(string aHost, int aPorta, TimeSpan aTimeout, CancellationToken aCt)
    {
        var aceitas = new List<string>();
        string? cifra = null;
        X509Certificate2? cert = null;
        var conectou = false;

        foreach (var (nome, protocolo) in _versoes)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(aCt);
            cts.CancelAfter(aTimeout);
            try
            {
                using var tcp = new System.Net.Sockets.TcpClient();
                await tcp.ConnectAsync(aHost, aPorta, cts.Token);
                using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = aHost,
                    EnabledSslProtocols = protocolo,
                }, cts.Token);
                aceitas.Add(nome);
                conectou = true;
                cifra ??= ssl.NegotiatedCipherSuite.ToString();
                if (cert == null && ssl.RemoteCertificate != null)
                    cert = new X509Certificate2(ssl.RemoteCertificate);
            }
            catch { /* versão recusada */ }
        }

        if (cert == null)
            return new ResultadoTls(conectou, false, false, false, false, null, null, aceitas, cifra);

        var expirado = cert.NotAfter.ToUniversalTime() < DateTime.UtcNow;
        var autoAssinado = cert.Issuer == cert.Subject;
        var hostIncorreto = !HostConfere(cert, aHost);

        return new ResultadoTls(conectou, !expirado && !autoAssinado && !hostIncorreto,
            expirado, autoAssinado, hostIncorreto, cert.Issuer, cert.NotAfter.ToString("yyyy-MM-dd"), aceitas, cifra);
    }

    private static bool HostConfere(X509Certificate2 aCert, string aHost)
    {
        var sans = aCert.Extensions
            .OfType<X509SubjectAlternativeNameExtension>()
            .SelectMany(e => e.EnumerateDnsNames())
            .ToList();
        if (sans.Count == 0)
            return aCert.GetNameInfo(X509NameType.DnsName, false)
                .Equals(aHost, StringComparison.OrdinalIgnoreCase);

        return sans.Any(s => s.Equals(aHost, StringComparison.OrdinalIgnoreCase)
            || (s.StartsWith("*.") && aHost.EndsWith(s[1..], StringComparison.OrdinalIgnoreCase)));
    }
}
