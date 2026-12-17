using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Hash estável pra identificar "o mesmo achado" independente de detalhe que muda a cada
/// execução (um id de sessão na URL, por exemplo). Disponível pra quem for gerar uma nova
/// Chave de achado; NÃO foi aplicado retroativamente aos módulos existentes (Recon, Varredura,
/// Dast...) porque cada um já tem sua própria convenção de Chave gravada no banco — trocar a
/// fórmula agora faria todo achado já existente "sumir" e reaparecer como novo, perdendo
/// Ocorrencias/PrimeiraVez/status (FalsoPositivo/Aceito) de produção. Fica pronto pra um módulo
/// novo adotar, ou pra uma migração deliberada de dado que ninguém pediu ainda.
/// </summary>
public static partial class AchadoFingerprint
{
    public static string Calcular(string aRegraCodigo, string aMetodoHttp, string aRota, string? aParametro)
    {
        var chave = $"{aRegraCodigo}|{aMetodoHttp.ToUpperInvariant()}|{NormalizarRota(aRota)}|{aParametro ?? ""}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(chave))).ToLowerInvariant();
    }

    /// <summary>Troca segmento numérico ou GUID por "{id}" — /pedido/123 e /pedido/456 são a mesma rota.</summary>
    private static string NormalizarRota(string aRota)
    {
        var semGuid = GuidNaRotaRegex().Replace(aRota, "/{id}");
        return NumeroNaRotaRegex().Replace(semGuid, "/{id}").TrimEnd('/').ToLowerInvariant();
    }

    [GeneratedRegex(@"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")]
    private static partial Regex GuidNaRotaRegex();

    [GeneratedRegex(@"/\d+(?=/|$)")]
    private static partial Regex NumeroNaRotaRegex();
}
