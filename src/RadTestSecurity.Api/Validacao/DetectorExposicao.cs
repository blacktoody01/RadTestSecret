using System.Text.Json;

namespace RadTestSecurity.Api.Validacao;

/// <summary>O que se espera achar num caminho de exposição.</summary>
public enum TipoExposicao { SwaggerUi, ContratoOpenApi, AppSettings, WebConfig }

/// <summary>
/// Decide se um caminho de exposição (Swagger, appsettings, web.config) devolveu o arquivo de verdade.
/// Uma SPA (React/Vite, ou MapFallbackToFile no ASP.NET) responde 200 com o index.html para qualquer
/// caminho que não existe: HTTP 200 sozinho não prova nada. Por isso confere o conteúdo e compara com
/// a resposta de uma rota inventada (referência).
/// </summary>
public static class DetectorExposicao
{
    public static TipoExposicao TipoDoCaminho(string aCaminho)
    {
        var c = aCaminho.ToLowerInvariant();
        var semQuery = c.Split('?', '#')[0];
        if (semQuery.EndsWith("web.config")) return TipoExposicao.WebConfig;
        if (semQuery.Contains("appsettings") && semQuery.EndsWith(".json")) return TipoExposicao.AppSettings;
        if (semQuery.EndsWith(".json") || semQuery.EndsWith(".yaml") || semQuery.EndsWith(".yml")) return TipoExposicao.ContratoOpenApi;
        return TipoExposicao.SwaggerUi;
    }

    /// <summary>
    /// Gravidade de uma exposição confirmada. Swagger/contrato aberto em Dev é aceitável (mesma política
    /// do CFG-03 da Checagem): fica como alerta Low, não reprova. Arquivo de configuração exposto e
    /// Swagger fora de Dev continuam High.
    /// </summary>
    public static string Impacto(TipoExposicao aTipo, string? aAmbiente) =>
        (aTipo is TipoExposicao.SwaggerUi or TipoExposicao.ContratoOpenApi) && aAmbiente == "Dev" ? "Low" : "High";

    /// <summary>Caminho de referência: não existe em nenhum servidor.</summary>
    public static string CaminhoReferencia() => $"/nao-existe-rts-{Guid.NewGuid():N}";

    /// <summary>A resposta tem a cara do arquivo esperado?</summary>
    public static bool ConteudoConfere(TipoExposicao aTipo, string? aCorpo)
    {
        if (string.IsNullOrWhiteSpace(aCorpo)) return false;
        var t = aCorpo.TrimStart('﻿', ' ', '\t', '\r', '\n');

        return aTipo switch
        {
            TipoExposicao.SwaggerUi =>
                t.Contains("swagger-ui", StringComparison.OrdinalIgnoreCase)
                || t.Contains("SwaggerUIBundle", StringComparison.Ordinal)
                || t.Contains("redoc", StringComparison.OrdinalIgnoreCase),
            TipoExposicao.ContratoOpenApi => EhContratoOpenApi(t),
            TipoExposicao.AppSettings => EhObjetoJson(t),
            TipoExposicao.WebConfig => t.Contains("<configuration", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>Mesma página que a rota inventada devolveu (o index.html da SPA)?</summary>
    public static bool MesmaQueReferencia(string? aCorpo, string? aReferencia)
    {
        if (string.IsNullOrEmpty(aCorpo) || string.IsNullOrEmpty(aReferencia)) return false;
        if (aCorpo == aReferencia) return true;
        var diff = Math.Abs(aCorpo.Length - aReferencia.Length);
        return diff <= Math.Max(16, aReferencia.Length * 0.02);
    }

    /// <summary>Resposta 200 que é HTML de página (provável front da SPA).</summary>
    public static bool PareceHtml(string? aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return false;
        var t = aCorpo.TrimStart('﻿', ' ', '\t', '\r', '\n');
        return t.StartsWith("<!DOCTYPE html", StringComparison.OrdinalIgnoreCase) || t.StartsWith("<html", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Exposto de verdade: 2xx, não é a página da rota inventada e o conteúdo é o do arquivo.
    /// <paramref name="aPaginaDoFront"/> sai true quando o 200 era só o index.html da SPA.
    /// </summary>
    public static bool EstaExposto(int aStatus, string? aCorpo, TipoExposicao aTipo, string? aReferencia, out bool aPaginaDoFront)
    {
        aPaginaDoFront = false;
        if (aStatus is < 200 or >= 300 || string.IsNullOrWhiteSpace(aCorpo)) return false;

        var confere = ConteudoConfere(aTipo, aCorpo);
        if (MesmaQueReferencia(aCorpo, aReferencia) || (!confere && PareceHtml(aCorpo)))
        {
            aPaginaDoFront = true;
            return false;
        }
        return confere;
    }

    private static bool EhContratoOpenApi(string aTexto)
    {
        if (aTexto.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(aTexto, OpcoesJson);
                var raiz = doc.RootElement;
                return raiz.ValueKind == JsonValueKind.Object
                    && (raiz.TryGetProperty("openapi", out _) || raiz.TryGetProperty("swagger", out _));
            }
            catch (JsonException) { return false; }
        }
        // YAML
        return (aTexto.StartsWith("openapi:", StringComparison.Ordinal) || aTexto.StartsWith("swagger:", StringComparison.Ordinal))
               && aTexto.Contains("paths:", StringComparison.Ordinal);
    }

    private static bool EhObjetoJson(string aTexto)
    {
        if (!aTexto.StartsWith('{')) return false;
        try
        {
            using var doc = JsonDocument.Parse(aTexto, OpcoesJson);
            return doc.RootElement.ValueKind == JsonValueKind.Object;
        }
        catch (JsonException) { return false; }
    }

    // appsettings aceita comentário e vírgula sobrando
    private static readonly JsonDocumentOptions OpcoesJson = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };
}
