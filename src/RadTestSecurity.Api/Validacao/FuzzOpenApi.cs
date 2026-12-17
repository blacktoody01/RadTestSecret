using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Validacao;

/// <summary>Parâmetro de rota ou de query lido do contrato. Tipo: integer, number, boolean, uuid, date, string.</summary>
public record ParamContrato(string Nome, string Tipo);

/// <summary>Uma operação do contrato OpenAPI, com o que é preciso para montar requisições válidas e inválidas.</summary>
public record OperacaoContrato(
    string Metodo, string Caminho, List<ParamContrato> Rota, List<ParamContrato> Query, JsonNode? CorpoExemplo, bool TemCorpo);

/// <summary>Um caso de fuzzing: a requisição pronta e o que foi alterado.</summary>
/// <param name="Invalido">true = entrada que a API deveria recusar (aceitar com 2xx numa escrita é falha).</param>
public record CasoFuzz(string Descricao, string CaminhoEQuery, string? Corpo, bool Invalido);

/// <summary>Tipo de falha que o fuzzing encontrou.</summary>
public enum FalhaFuzz { VazouDetalhe, Erro500, AceitouInvalido, Lento }

/// <summary>
/// Fuzzing guiado pelo contrato OpenAPI (mesma ideia do Schemathesis), sem dependência externa.
/// Para cada operação monta uma requisição válida e altera UMA coisa por vez: id negativo, número que estoura,
/// tipo errado, texto enorme, campo nulo, JSON quebrado. A API boa responde 400/404/422; a falha é 500,
/// stack trace / SQL na resposta, escrita que aceita dado inválido ou resposta lenta demais.
/// Não usa payload de injeção (aspas, SQL, script): isso é do SQLi Lab e do DAST.
/// Funções puras: a parte de rede fica no ValidacaoJobWorker.
/// </summary>
public static partial class FuzzOpenApi
{
    public const int MaxCasosPorOperacao = 12;
    public static readonly TimeSpan LimiteLento = TimeSpan.FromSeconds(8);

    private static readonly string[] _metodos = ["get", "post", "put", "patch", "delete"];
    private const int MaxCamposCorpo = 6;
    private const int MaxParams = 4;

    // ─── Leitura do contrato ─────────────────────────────────

    public static List<OperacaoContrato> LerOperacoes(string aContrato)
    {
        var lista = new List<OperacaoContrato>();
        JsonElement raiz;
        try { raiz = JsonDocument.Parse(aContrato).RootElement.Clone(); }
        catch (JsonException) { return lista; }
        if (!raiz.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object) return lista;

        foreach (var caminho in paths.EnumerateObject())
        {
            if (caminho.Value.ValueKind != JsonValueKind.Object) continue;
            var doCaminho = caminho.Value.TryGetProperty("parameters", out var pc) ? pc : default;

            foreach (var metodo in _metodos)
            {
                if (!caminho.Value.TryGetProperty(metodo, out var op) || op.ValueKind != JsonValueKind.Object) continue;

                var rota = new List<ParamContrato>();
                var query = new List<ParamContrato>();
                JsonNode? corpo = null;
                var temCorpo = false;

                foreach (var parametros in new[] { doCaminho, op.TryGetProperty("parameters", out var po) ? po : default })
                {
                    if (parametros.ValueKind != JsonValueKind.Array) continue;
                    foreach (var pRaw in parametros.EnumerateArray())
                    {
                        var p = ExemplosOpenApi.Resolver(raiz, pRaw, 0);
                        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("in", out var onde)) continue;
                        var nome = p.TryGetProperty("name", out var n) ? n.GetString() : null;
                        if (string.IsNullOrWhiteSpace(nome)) continue;
                        var tipo = TipoDe(raiz, p);
                        switch (onde.GetString())
                        {
                            case "path": if (rota.All(x => x.Nome != nome)) rota.Add(new(nome, tipo)); break;
                            case "query": if (query.All(x => x.Nome != nome)) query.Add(new(nome, tipo)); break;
                            case "body" when p.TryGetProperty("schema", out var sb):             // Swagger 2
                                corpo = ExemplosOpenApi.Exemplo(raiz, sb, 0);
                                temCorpo = true;
                                break;
                        }
                    }
                }

                if (op.TryGetProperty("requestBody", out var rbRaw))                           // OpenAPI 3
                {
                    var rb = ExemplosOpenApi.Resolver(raiz, rbRaw, 0);
                    if (rb.ValueKind == JsonValueKind.Object && rb.TryGetProperty("content", out var conteudo) && conteudo.ValueKind == JsonValueKind.Object)
                    {
                        var json = conteudo.EnumerateObject().FirstOrDefault(c => c.Name.Contains("json", StringComparison.OrdinalIgnoreCase));
                        if (json.Value.ValueKind == JsonValueKind.Object)
                        {
                            temCorpo = true;
                            if (json.Value.TryGetProperty("schema", out var s)) corpo = ExemplosOpenApi.Exemplo(raiz, s, 0);
                        }
                    }
                }

                // parâmetro {x} no caminho que o contrato não declarou
                foreach (Match m in ParametroNoCaminho().Matches(caminho.Name))
                    if (rota.All(x => x.Nome != m.Groups[1].Value)) rota.Add(new(m.Groups[1].Value, "string"));

                lista.Add(new OperacaoContrato(metodo.ToUpperInvariant(), "/" + caminho.Name.Trim().TrimStart('/'), rota, query, corpo, temCorpo));
            }
        }
        return lista;
    }

    [GeneratedRegex(@"\{([^}/]+)\}")]
    private static partial Regex ParametroNoCaminho();

    private static string TipoDe(JsonElement aRaiz, JsonElement aParametro)
    {
        var s = aParametro.TryGetProperty("schema", out var sc) ? ExemplosOpenApi.Resolver(aRaiz, sc, 0) : aParametro;
        if (s.ValueKind != JsonValueKind.Object) return "string";
        var tipo = s.TryGetProperty("type", out var t)
            ? t.ValueKind == JsonValueKind.Array ? t.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => x != "null") : t.GetString()
            : null;
        var formato = s.TryGetProperty("format", out var f) ? f.GetString() : null;
        return (tipo, formato) switch
        {
            ("integer", _) => "integer",
            ("number", _) => "number",
            ("boolean", _) => "boolean",
            ("string", "uuid") => "uuid",
            ("string", "date" or "date-time") => "date",
            _ => "string",
        };
    }

    // ─── Geração dos casos ───────────────────────────────────

    public static string ValorValido(string aTipo) => aTipo switch
    {
        "integer" => "1",
        "number" => "1.5",
        "boolean" => "true",
        "uuid" => "00000000-0000-0000-0000-000000000001",
        "date" => "2026-01-01",
        _ => "teste",
    };

    /// <summary>Valores ruins para um parâmetro do tipo dado: (descrição, valor).</summary>
    public static IEnumerable<(string Descricao, string Valor)> ValoresRuins(string aTipo)
    {
        switch (aTipo)
        {
            case "integer":
                yield return ("número negativo", "-1");
                yield return ("número maior que o Int64", "99999999999999999999");
                yield return ("texto no lugar de número", "abc");
                yield return ("zero", "0");
                break;
            case "number":
                yield return ("texto no lugar de número", "abc");
                yield return ("número gigante", "1e309");
                break;
            case "boolean":
                yield return ("texto no lugar de booleano", "talvez");
                break;
            case "uuid":
                yield return ("GUID inválido", "nao-e-guid");
                yield return ("número no lugar de GUID", "1");
                break;
            case "date":
                yield return ("data inexistente", "2026-13-45");
                yield return ("data fora de faixa", "0001-01-01");
                break;
            default:
                yield return ("texto de 5.000 caracteres", new string('A', 5000));
                yield return ("acentos e emoji", "çãõ€😀");
                break;
        }
    }

    public static List<CasoFuzz> Casos(OperacaoContrato aOp)
    {
        var grupos = new List<List<CasoFuzz>>();

        // 1) Parâmetros de rota, um por vez
        foreach (var p in aOp.Rota.Take(MaxParams))
            grupos.Add(ValoresRuins(p.Tipo)
                .Select(v => new CasoFuzz($"{{{p.Nome}}} = {Resumir(v.Valor)} ({v.Descricao})",
                    MontarUrl(aOp, p.Nome, v.Valor, null, null), CorpoValido(aOp), Invalido: v.Descricao != "zero"))
                .ToList());

        // 2) Query, um por vez
        foreach (var q in aOp.Query.Take(MaxParams))
            grupos.Add(ValoresRuins(q.Tipo).Append(("vazio", ""))
                .Select(v => new CasoFuzz($"?{q.Nome}={Resumir(v.Item2)} ({v.Item1})",
                    MontarUrl(aOp, null, null, q.Nome, v.Item2), CorpoValido(aOp), Invalido: false))
                .ToList());

        // 3) Corpo
        if (aOp.TemCorpo && aOp.Metodo is "POST" or "PUT" or "PATCH")
        {
            var url = MontarUrl(aOp, null, null, null, null);
            grupos.Add(
            [
                new("corpo JSON quebrado ({)", url, "{", Invalido: true),
                new("corpo null", url, "null", Invalido: true),
                new("lista no lugar do objeto ([])", url, "[]", aOp.CorpoExemplo is JsonObject),
                new("objeto vazio ({})", url, "{}", Invalido: false),
            ]);

            if (aOp.CorpoExemplo is JsonObject exemplo)
                foreach (var (campo, valor) in exemplo.Take(MaxCamposCorpo).ToList())
                    grupos.Add(MutacoesDoCampo(campo, valor)
                        .Select(m =>
                        {
                            var copia = (JsonObject)exemplo.DeepClone();
                            copia[campo] = m.Valor?.DeepClone();
                            return new CasoFuzz($"campo {campo} = {m.Descricao}", url, copia.ToJsonString(), m.Invalido);
                        })
                        .ToList());
        }

        // Intercala os grupos: com o teto por operação, cada parâmetro/campo ganha pelo menos um caso
        var casos = new List<CasoFuzz>();
        for (var i = 0; casos.Count < MaxCasosPorOperacao && grupos.Any(g => i < g.Count); i++)
            foreach (var g in grupos.Where(g => i < g.Count))
                if (casos.Count < MaxCasosPorOperacao) casos.Add(g[i]);
        return casos;
    }

    private static IEnumerable<(string Descricao, JsonNode? Valor, bool Invalido)> MutacoesDoCampo(string aCampo, JsonNode? aValor)
    {
        switch (aValor)
        {
            case JsonValue v when v.TryGetValue<string>(out _):
                yield return ("texto de 10.000 caracteres", JsonValue.Create(new string('A', 10_000)), false);
                yield return ("número no lugar de texto", JsonValue.Create(12345), false);
                yield return ("null", null, false);
                break;
            case JsonValue v when v.TryGetValue<bool>(out _):
                yield return ("texto no lugar de booleano", JsonValue.Create("talvez"), true);
                break;
            case JsonValue v when v.GetValueKind() == JsonValueKind.Number:
                yield return ("texto no lugar de número", JsonValue.Create("abc"), true);
                yield return ("número que estoura (1e20)", JsonNode.Parse("100000000000000000000"), true);
                yield return ("número negativo", JsonValue.Create(-1), false);
                break;
            case JsonObject:
                yield return ("texto no lugar de objeto", JsonValue.Create("abc"), true);
                yield return ("null", null, false);
                break;
            case JsonArray:
                yield return ("texto no lugar de lista", JsonValue.Create("abc"), true);
                yield return ("lista com 1.000 itens", new JsonArray(Enumerable.Range(0, 1000).Select(i => (JsonNode?)JsonValue.Create(i)).ToArray()), false);
                break;
            default:
                yield return ("texto de 10.000 caracteres", JsonValue.Create(new string('A', 10_000)), false);
                break;
        }
    }

    private static string? CorpoValido(OperacaoContrato aOp) =>
        aOp.TemCorpo && aOp.Metodo is "POST" or "PUT" or "PATCH" ? aOp.CorpoExemplo?.ToJsonString() ?? "{}" : null;

    /// <summary>Caminho com os parâmetros preenchidos (valor válido, menos o que está sendo alterado) e a query.</summary>
    public static string MontarUrl(OperacaoContrato aOp, string? aParamRota, string? aValorRota, string? aParamQuery, string? aValorQuery)
    {
        var caminho = ParametroNoCaminho().Replace(aOp.Caminho, m =>
        {
            var nome = m.Groups[1].Value;
            var valor = nome == aParamRota ? aValorRota! : ValorValido(aOp.Rota.FirstOrDefault(p => p.Nome == nome)?.Tipo ?? "string");
            return Uri.EscapeDataString(valor);
        });
        if (aParamQuery == null) return caminho;
        return caminho + "?" + Uri.EscapeDataString(aParamQuery) + "=" + Uri.EscapeDataString(aValorQuery ?? "");
    }

    private static string Resumir(string aValor) => aValor.Length > 24 ? aValor[..12] + $"…({aValor.Length} car.)" : aValor;

    // ─── Avaliação da resposta ───────────────────────────────

    [GeneratedRegex(@"\bat [A-Z][\w`]*(\.[\w`<>]+)+\(|\w+Exception\b|Microsoft\.Data\.SqlClient|System\.Data\.SqlClient|SqlException|Npgsql|ORA-\d{5}|Incorrect syntax near|Invalid column name|Invalid object name|[A-Z]:\\[\w\\. -]+\.cs\b|/[\w/.-]+\.cs:line \d+|DeveloperExceptionPage|An unhandled exception occurred")]
    private static partial Regex Vazamento();

    /// <summary>Trecho da resposta que mostra detalhe interno (stack trace, SQL, caminho de arquivo). null = nada.</summary>
    public static string? TrechoVazado(string? aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return null;
        var m = Vazamento().Match(aCorpo);
        if (!m.Success) return null;
        var ini = Math.Max(0, m.Index - 120);
        return aCorpo.Substring(ini, Math.Min(400, aCorpo.Length - ini)).Trim();
    }

    /// <summary>Decide se a resposta é falha. Status 0 = sem resposta (timeout/conexão).</summary>
    public static FalhaFuzz? Avaliar(string aMetodo, CasoFuzz aCaso, int aStatus, string? aCorpo, TimeSpan aDuracao)
    {
        if (aStatus >= 400 && TrechoVazado(aCorpo) != null) return FalhaFuzz.VazouDetalhe;
        if (aStatus >= 500) return FalhaFuzz.Erro500;
        if (aCaso.Invalido && aStatus is >= 200 and < 300 && aMetodo is "POST" or "PUT" or "PATCH") return FalhaFuzz.AceitouInvalido;
        if (aDuracao >= LimiteLento) return FalhaFuzz.Lento;
        return null;
    }

    public static string Severidade(FalhaFuzz aFalha) => aFalha switch
    {
        FalhaFuzz.VazouDetalhe => "High",
        FalhaFuzz.Erro500 => "Medium",
        FalhaFuzz.AceitouInvalido => "Medium",
        _ => "Low",
    };

    public static string Titulo(FalhaFuzz aFalha) => aFalha switch
    {
        FalhaFuzz.VazouDetalhe => "Resposta de erro expõe detalhe interno (stack trace / SQL)",
        FalhaFuzz.Erro500 => "Erro 500 com entrada inválida",
        FalhaFuzz.AceitouInvalido => "Escrita aceitou dado inválido",
        _ => "Resposta lenta com entrada inválida",
    };

    public static string Recomendacao(FalhaFuzz aFalha) => aFalha switch
    {
        FalhaFuzz.VazouDetalhe =>
            "Nunca devolva exceção ao cliente: use UseExceptionHandler/ProblemDetails fora de Development e registre o detalhe só no log. " +
            "O stack trace e o texto do SQL mostram ao atacante tabelas, colunas e a estrutura do código.",
        FalhaFuzz.Erro500 =>
            "Valide a entrada antes de usar ([ApiController] + DataAnnotations/FluentValidation, tipos de rota como {id:int}) e devolva 400. " +
            "Um 500 com dado inválido costuma ser conversão sem TryParse, null não tratado ou valor que estoura a coluna no banco.",
        FalhaFuzz.AceitouInvalido =>
            "A rota respondeu 2xx para um corpo que não segue o contrato. Valide o modelo (ModelState) e recuse com 400. " +
            "Confira se o pedido criou ou alterou registro no banco de homologação.",
        _ =>
            "A rota demorou demais com entrada grande ou fora do padrão. Limite o tamanho dos campos e da paginação e confira consultas sem índice.",
    };
}
