using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Bloco D (regra de gravação): achado só é Confirmado com as três evidências — Prova,
/// Controle e Baseline. Falta alguma → Confianca 'Suspeita' e Situacao 'SemControle'.
/// Pura, para o AchadoService (gravação) e o veredito usarem a mesma decisão.
/// </summary>
public static class RegraEvidencia
{
    public const string Confirmado = "Confirmado";
    public const string Suspeita = "Suspeita";
    public const string SemControle = "SemControle";

    public static (string Confianca, string? Situacao) Avaliar(IEnumerable<EvidenciaPapel>? aEvidencias)
    {
        var papeis = (aEvidencias ?? [])
            .Where(e => !string.IsNullOrWhiteSpace(e.Conteudo))
            .Select(e => e.Papel)
            .ToHashSet(StringComparer.Ordinal);

        return PapelEvidencia.Obrigatorios.All(papeis.Contains)
            ? (Confirmado, null)
            : (Suspeita, SemControle);
    }
}
