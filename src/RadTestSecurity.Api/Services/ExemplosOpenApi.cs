using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>Querystring e corpo JSON de exemplo para uma operação (dá ao ZAP onde injetar).</summary>
public record ExemploRequisicao(string? Query, string? CorpoJson);

/// <summary>Monta exemplos de requisição a partir de um contrato OpenAPI 3 ou Swagger 2.</summary>
public static partial class ExemplosOpenApi
{
    private const int MaxProfundidade = 5;
    private const int MaxPropriedades = 40;
    private static readonly string[] _metodos = ["get", "post", "put", "patch", "delete"];

    [GeneratedRegex(@"\{[^}]*\}")]
    private static partial Regex ParametroDeRota();

    /// <summary>Chave de busca: método + caminho com parâmetros normalizados ({clienteId} e {id} batem).</summary>
    public static string Chave(string aMetodo, string aCaminho) =>
        aMetodo.ToUpperInvariant() + " " + ParametroDeRota().Replace("/" + aCaminho.Split('?')[0].Trim().Trim('/'), "{id}").ToLowerInvariant();

    public static Dictionary<string, ExemploRequisicao> Montar(string aContrato)
    {
        var exemplos = new Dictionary<string, ExemploRequisicao>();
        JsonElement raiz;
        try { raiz = JsonDocument.Parse(aContrato).RootElement.Clone(); }
        catch (JsonException) { return exemplos; }
        if (!raiz.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object) return exemplos;

        foreach (var caminho in paths.EnumerateObject())
        {
            if (caminho.Value.ValueKind != JsonValueKind.Object) continue;
            var parametrosDoCaminho = caminho.Value.TryGetProperty("parameters", out var pc) ? pc : default;

            foreach (var metodo in _metodos)
            {
                if (!caminho.Value.TryGetProperty(metodo, out var op) || op.ValueKind != JsonValueKind.Object) continue;

                var query = new List<string>();
                JsonNode? corpo = null;
                foreach (var lista in new[] { parametrosDoCaminho, op.TryGetProperty("parameters", out var po) ? po : default })
                {
                    if (lista.ValueKind != JsonValueKind.Array) continue;
                    foreach (var pRaw in lista.EnumerateArray())
                    {
                        var p = Resolver(raiz, pRaw, 0);
                        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("in", out var onde)) continue;
                        var nome = p.TryGetProperty("name", out var n) ? n.GetString() : null;
                        switch (onde.GetString())
                        {
                            case "query" when nome != null && query.Count < 10:
                                var valor = p.TryGetProperty("schema", out var sq) ? Exemplo(raiz, sq, 0) : Primitivo(p);
                                query.Add($"{Uri.EscapeDataString(nome)}={Uri.EscapeDataString(Texto(valor))}");
                                break;
                            case "body" when p.TryGetProperty("schema", out var sb):   // Swagger 2
                                corpo = Exemplo(raiz, sb, 0);
                                break;
                        }
                    }
                }

                if (op.TryGetProperty("requestBody", out var rbRaw))            // OpenAPI 3
                {
                    var rb = Resolver(raiz, rbRaw, 0);
                    if (rb.ValueKind == JsonValueKind.Object && rb.TryGetProperty("content", out var conteudo) && conteudo.ValueKind == JsonValueKind.Object)
                    {
                        var tipo = conteudo.EnumerateObject().FirstOrDefault(c => c.Name.Contains("json", StringComparison.OrdinalIgnoreCase));
                        if (tipo.Value.ValueKind == JsonValueKind.Object && tipo.Value.TryGetProperty("schema", out var s))
                            corpo = Exemplo(raiz, s, 0);
                    }
                }

                if (query.Count == 0 && corpo == null) continue;
                exemplos[Chave(metodo, caminho.Name)] = new ExemploRequisicao(
                    query.Count > 0 ? string.Join("&", query) : null,
                    corpo?.ToJsonString());
            }
        }
        return exemplos;
    }

    internal static JsonElement Resolver(JsonElement aRaiz, JsonElement aNo, int aProfundidade)
    {
        var no = aNo;
        for (var i = 0; i < 5 && no.ValueKind == JsonValueKind.Object && no.TryGetProperty("$ref", out var r) && aProfundidade < MaxProfundidade; i++)
        {
            var refStr = r.GetString();
            if (refStr == null || !refStr.StartsWith("#/")) return default;
            var atual = aRaiz;
            foreach (var parte in refStr[2..].Split('/'))
            {
                var nome = parte.Replace("~1", "/").Replace("~0", "~");
                if (atual.ValueKind != JsonValueKind.Object || !atual.TryGetProperty(nome, out atual)) return default;
            }
            no = atual;
        }
        return no;
    }

    internal static JsonNode? Exemplo(JsonElement aRaiz, JsonElement aSchemaRaw, int aProfundidade)
    {
        if (aProfundidade > MaxProfundidade) return null;
        var s = Resolver(aRaiz, aSchemaRaw, aProfundidade);
        if (s.ValueKind != JsonValueKind.Object) return null;

        if (s.TryGetProperty("example", out var ex)) return JsonNode.Parse(ex.GetRawText());
        if (s.TryGetProperty("enum", out var en) && en.ValueKind == JsonValueKind.Array && en.GetArrayLength() > 0)
            return JsonNode.Parse(en[0].GetRawText());
        foreach (var alternativa in new[] { "oneOf", "anyOf" })
            if (s.TryGetProperty(alternativa, out var alt) && alt.ValueKind == JsonValueKind.Array && alt.GetArrayLength() > 0)
                return Exemplo(aRaiz, alt[0], aProfundidade + 1);
        if (s.TryGetProperty("allOf", out var todos) && todos.ValueKind == JsonValueKind.Array)
        {
            var junto = new JsonObject();
            foreach (var parte in todos.EnumerateArray())
                if (Exemplo(aRaiz, parte, aProfundidade + 1) is JsonObject o)
                    foreach (var (k, v) in o.ToList()) { o.Remove(k); junto[k] = v; }
            return junto;
        }

        var tipo = s.TryGetProperty("type", out var t)
            ? (t.ValueKind == JsonValueKind.Array ? t.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => x != "null") : t.GetString())
            : s.TryGetProperty("properties", out _) ? "object" : null;

        switch (tipo)
        {
            case "object":
                var obj = new JsonObject();
                if (s.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
                    foreach (var p in props.EnumerateObject().Take(MaxPropriedades))
                        obj[p.Name] = Exemplo(aRaiz, p.Value, aProfundidade + 1);
                return obj;
            case "array":
                var item = s.TryGetProperty("items", out var it) ? Exemplo(aRaiz, it, aProfundidade + 1) : null;
                return item == null ? new JsonArray() : new JsonArray(item);
            case "integer": return 1;
            case "number": return 1.5;
            case "boolean": return true;
            case "string": return Texto(s);
            default: return null;
        }
    }

    private static JsonNode? Primitivo(JsonElement aParametro) =>
        aParametro.TryGetProperty("type", out var t) && t.GetString() is "integer" or "number" ? 1 : "teste";

    private static string Texto(JsonElement aSchema) =>
        (aSchema.TryGetProperty("format", out var f) ? f.GetString() : null) switch
        {
            "email" => "teste@exemplo.com",
            "date-time" => "2026-01-01T00:00:00Z",
            "date" => "2026-01-01",
            "uuid" => "00000000-0000-0000-0000-000000000001",
            "uri" or "url" => "https://exemplo.com",
            "password" => "Teste@123",
            _ => "teste",
        };

    private static string Texto(JsonNode? aValor) => aValor switch
    {
        null => "1",
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        _ => aValor.ToJsonString().Trim('"'),
    };
}
