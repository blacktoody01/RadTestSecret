using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Sqli;

/// <summary>
/// Um lugar da requisição onde o valor do usuário entra na consulta: um {id} do caminho,
/// um parâmetro da query ou um campo do corpo. Construir(valor) monta o pedido com esse ponto
/// recebendo <paramref>valor</paramref> e todos os outros com valores válidos.
/// </summary>
public record AlvoInjecao(AlvoRota Rota, string Descricao, string ValorBaseline, Func<string, HttpRequestMessage> Construir);

/// <summary>
/// Expande uma rota nos pontos reais onde dá para injetar. Usa o contrato OpenAPI (quando existe)
/// para descobrir os parâmetros de query e os campos do corpo, e usa IDs reais nos {id} do caminho,
/// para a injeção chegar ao SELECT em vez de bater em 400/404. Sem contrato, cai no comportamento antigo
/// (um palpite em ?id= ou no corpo {id, nome}), marcado como palpite.
/// </summary>
public static partial class InjecaoRotas
{
    private const int MaxPontosPorRota = 8;

    // Mantém a aspa (') literal no corpo, para o payload chegar inteiro ao banco e a evidência ficar legível
    private static readonly System.Text.Json.JsonSerializerOptions _jsonLiteral =
        new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [GeneratedRegex(@"\{[^}/]+\}")]
    private static partial Regex Placeholder();

    public static List<AlvoInjecao> Pontos(string aUrlBase, AlvoRota aRota, ExemploRequisicao? aExemplo, IReadOnlyList<string> aIdsReais)
    {
        var idBase = aIdsReais.Count > 0 ? aIdsReais[0] : "1";
        var matches = Placeholder().Matches(aRota.Caminho);
        var metodo = aRota.Metodo.ToUpperInvariant();
        var temCorpo = metodo is "POST" or "PUT" or "PATCH";

        // Query válida de exemplo, como lista de pares (nome, valor)
        var query = new List<(string Nome, string Valor)>();
        if (!string.IsNullOrEmpty(aExemplo?.Query))
            foreach (var par in aExemplo!.Query!.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var i = par.IndexOf('=');
                query.Add(i < 0 ? (par, "") : (par[..i], par[(i + 1)..]));
            }

        // Corpo válido de exemplo e seus campos
        JsonNode? corpoExemplo = null;
        var campos = new List<CampoCorpo>();
        if (temCorpo && !string.IsNullOrEmpty(aExemplo?.CorpoJson))
        {
            try { corpoExemplo = JsonNode.Parse(aExemplo!.CorpoJson!); } catch (System.Text.Json.JsonException) { }
            if (corpoExemplo != null) ColetarCampos(corpoExemplo, [], campos);
        }

        string CaminhoCom(int aAlvo, string aValor)
        {
            var sb = new StringBuilder();
            var ult = 0; var i = 0;
            foreach (Match m in matches)
            {
                sb.Append(aRota.Caminho, ult, m.Index - ult);
                sb.Append(Uri.EscapeDataString(i == aAlvo ? aValor : idBase));
                ult = m.Index + m.Length; i++;
            }
            sb.Append(aRota.Caminho, ult, aRota.Caminho.Length - ult);
            return sb.ToString();
        }

        string QueryCom(int aAlvo, string aValor) => string.Join("&", query.Select((p, j) =>
            $"{Uri.EscapeDataString(p.Nome)}={Uri.EscapeDataString(j == aAlvo ? aValor : p.Valor)}"));

        string? CorpoCom(CampoCorpo? aCampo, string aValor)
        {
            if (corpoExemplo == null) return null;
            var clone = corpoExemplo.DeepClone();
            if (aCampo != null) Definir(clone, aCampo.Segmentos, aValor);
            return clone.ToJsonString(_jsonLiteral);
        }

        HttpRequestMessage Montar(string aCaminho, string? aQuery, string? aCorpo)
        {
            var url = aUrlBase + aCaminho + (string.IsNullOrEmpty(aQuery) ? "" : "?" + aQuery);
            var m = metodo switch { "PUT" => HttpMethod.Put, "PATCH" => HttpMethod.Patch, "POST" => HttpMethod.Post, _ => HttpMethod.Get };
            var req = new HttpRequestMessage(m, url);
            if (aCorpo != null) req.Content = new StringContent(aCorpo, Encoding.UTF8, "application/json");
            return req;
        }

        var queryBase = query.Count > 0 ? QueryCom(-1, "") : null;
        var corpoBase = temCorpo ? CorpoCom(null, "") : null;
        var pontos = new List<AlvoInjecao>();

        // 1. Cada {id} do caminho é um ponto (usando ID real nos outros)
        for (var k = 0; k < matches.Count; k++)
        {
            var idx = k;
            var nome = matches[k].Value;
            pontos.Add(new AlvoInjecao(aRota, $"{nome} (caminho)", idBase,
                v => Montar(CaminhoCom(idx, v), queryBase, corpoBase)));
        }

        // 2. Cada parâmetro da query é um ponto
        for (var j = 0; j < query.Count; j++)
        {
            var idx = j;
            var p = query[j];
            pontos.Add(new AlvoInjecao(aRota, $"{p.Nome} (query)", p.Valor,
                v => Montar(CaminhoCom(-1, idBase), QueryCom(idx, v), corpoBase)));
        }

        // 3. Cada campo do corpo é um ponto
        foreach (var campo in campos)
        {
            var c = campo;
            pontos.Add(new AlvoInjecao(aRota, $"{c.Descricao} (corpo)", c.ValorExemplo,
                v => Montar(CaminhoCom(-1, idBase), queryBase, CorpoCom(c, v))));
        }

        // 4. Nada no contrato: palpite, como antes, para não deixar a rota sem teste
        if (pontos.Count == 0)
        {
            if (temCorpo)
                pontos.Add(new AlvoInjecao(aRota, "id, nome (corpo — palpite)", "1",
                    v => Montar(CaminhoCom(-1, idBase), null, $"{{\"id\":{Json(v)},\"nome\":{Json(v)}}}")));
            else
                pontos.Add(new AlvoInjecao(aRota, "id (query — palpite)", "1",
                    v => Montar(CaminhoCom(-1, idBase), $"id={Uri.EscapeDataString(v)}", null)));
        }

        return pontos.Count > MaxPontosPorRota ? pontos.Take(MaxPontosPorRota).ToList() : pontos;
    }

    private record CampoCorpo(List<object> Segmentos, string Descricao, string ValorExemplo);

    private static void ColetarCampos(JsonNode? aNo, List<object> aSegs, List<CampoCorpo> aAcc)
    {
        if (aAcc.Count >= MaxPontosPorRota) return;
        switch (aNo)
        {
            case JsonObject obj:
                foreach (var (nome, valor) in obj.ToList())
                    ColetarCampos(valor, [.. aSegs, nome], aAcc);
                break;
            case JsonArray arr when arr.Count > 0:
                ColetarCampos(arr[0], [.. aSegs, 0], aAcc);
                break;
            case JsonValue v:
                // Só injeta em texto e número; booleano/nulo não carrega consulta
                var kind = v.GetValueKind();
                if (kind is System.Text.Json.JsonValueKind.String or System.Text.Json.JsonValueKind.Number)
                    aAcc.Add(new CampoCorpo(aSegs, string.Join(".", aSegs), v.ToString()));
                break;
        }
    }

    private static void Definir(JsonNode aRaiz, List<object> aSegs, string aValor)
    {
        JsonNode no = aRaiz;
        for (var i = 0; i < aSegs.Count - 1; i++)
            no = aSegs[i] is int idx ? no[idx]! : no[(string)aSegs[i]]!;
        var ult = aSegs[^1];
        if (ult is int ai) no[ai] = aValor; else no[(string)ult] = aValor;
    }

    private static string Json(string aValor) =>
        "\"" + aValor.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n") + "\"";
}
