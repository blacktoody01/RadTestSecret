using System.Text.Json;
using System.Text.Json.Serialization;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>Fase 10: exporta os achados de um alvo em SARIF 2.1.0 — formato padrão que CI
/// (GitHub Code Scanning, Azure DevOps etc.) já sabe importar sem parser nenhum do nosso lado.</summary>
public static class SarifExport
{
    private static readonly JsonSerializerOptions _json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static string Gerar(IReadOnlyList<Achado> aAchados, string aFerramentaVersao)
    {
        var regras = aAchados
            .GroupBy(a => RegraId(a))
            .Select(g => new
            {
                id = g.Key,
                name = g.Key,
                shortDescription = new { text = g.First().Titulo },
                helpUri = (string?)null,
            })
            .ToList();

        var documento = new
        {
            version = "2.1.0",
            schema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            runs = new object[]
            {
                new
                {
                    tool = new
                    {
                        driver = new
                        {
                            name = "RadTestSecurity",
                            informationUri = "https://github.com/blacktoody01/RadTestSecret",
                            version = aFerramentaVersao,
                            rules = regras,
                        }
                    },
                    results = aAchados.Select(a => new
                    {
                        ruleId = RegraId(a),
                        level = NivelSarif(a.Severidade),
                        message = new { text = a.Titulo + (a.Cwe != null ? $" ({a.Cwe})" : "") },
                        locations = new object[]
                        {
                            new { physicalLocation = new { artifactLocation = new { uri = a.Chave } } }
                        },
                        partialFingerprints = new { radtestChave = $"{a.Etapa}|{a.Chave}" },
                        properties = new { severidade = a.Severidade, status = a.Status, ocorrencias = a.Ocorrencias },
                    }),
                }
            }
        };

        // "schema" vira "$schema" no SARIF — JsonPropertyName exige tipo nomeado, então troca aqui.
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(documento, _json));
        var texto = JsonSerializer.Serialize(doc.RootElement, _json);
        return texto.Replace("\"schema\":", "\"$schema\":");
    }

    private static string RegraId(Achado aAchado) => aAchado.Cwe ?? $"RADTEST-{aAchado.Etapa.ToUpperInvariant()}";

    private static string NivelSarif(string aSeveridade) => aSeveridade switch
    {
        "Critical" or "High" => "error",
        "Medium" => "warning",
        _ => "note",
    };
}
