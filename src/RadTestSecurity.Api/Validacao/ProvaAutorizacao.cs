using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Sqli;
// Bloco B: Models.SessaoAlvo (novo, matriz de autenticação) convive com este; aqui é o antigo.
using SessaoAlvo = RadTestSecurity.Api.Services.SessaoAlvo;

namespace RadTestSecurity.Api.Validacao;

/// <summary>
/// Teste de autorização entre usuários (IDOR / BOLA — falha nº 1 do OWASP API Top 10).
/// Entra com o Perfil A e o Perfil B e, SÓ COM GET:
///  1. Lê as listagens com cada perfil e separa os ids que só o A enxerga.
///  2. Abre o detalhe desses ids com o token do B. Se o B recebe o registro, é brecha comprovada.
///  3. Se os perfis são de empresas diferentes e as listagens vêm iguais, a separação por empresa falhou.
/// Nada é alterado no alvo.
/// </summary>
public static class ProvaAutorizacao
{
    public const string TipoAcessoCruzado = "AcessoCruzado";
    public const string TipoListagemCompartilhada = "ListagemCompartilhada";
    private const int MaxIdsPorRota = 3;

    private static readonly Regex Placeholder = new(@"\{[^}/]+\}", RegexOptions.Compiled);
    private static readonly string[] Envelopes = ["items", "data", "content", "results", "value", "lista", "registros", "itens", "dados", "rows", "records"];

    // ============================================================
    // PARTES PURAS (testáveis)
    // ============================================================

    /// Ids dos objetos de uma listagem: array no topo ou dentro de um envelope comum ({ items: [...] }).
    public static HashSet<string> ExtrairIds(string aJson)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        JsonNode? raiz;
        try { raiz = JsonNode.Parse(aJson); }
        catch (JsonException) { return ids; }

        var lista = raiz as JsonArray;
        if (lista == null && raiz is JsonObject obj)
            lista = Envelopes
                .Select(e => obj.FirstOrDefault(p => p.Key.Equals(e, StringComparison.OrdinalIgnoreCase)).Value as JsonArray)
                .FirstOrDefault(a => a != null);
        if (lista == null) return ids;

        foreach (var item in lista.OfType<JsonObject>())
        {
            var id = item.FirstOrDefault(p => p.Key.Equals("id", StringComparison.OrdinalIgnoreCase)).Value
                     ?? item.FirstOrDefault(p => p.Key.Equals("codigo", StringComparison.OrdinalIgnoreCase) || p.Key.Equals("guid", StringComparison.OrdinalIgnoreCase)).Value;
            if (id is JsonValue v && v.ToString() is { Length: > 0 and < 100 } texto)
                ids.Add(texto);
        }
        return ids;
    }

    /// Pares (detalhe, listagem): /api/clientes/{id} ↔ /api/clientes. Só rotas GET com UM parâmetro no fim.
    public static List<(AlvoRota Detalhe, AlvoRota Listagem)> ParearRotas(IReadOnlyList<AlvoRota> aRotasGet)
    {
        var listagens = aRotasGet.Where(r => !Placeholder.IsMatch(r.Caminho)).ToList();
        var pares = new List<(AlvoRota, AlvoRota)>();
        foreach (var det in aRotasGet)
        {
            var caminho = det.Caminho.Split('?')[0].TrimEnd('/');
            var ph = Placeholder.Matches(caminho);
            if (ph.Count != 1 || ph[0].Index + ph[0].Length != caminho.Length) continue;
            var baseLista = caminho[..ph[0].Index].TrimEnd('/');
            var lista = listagens.FirstOrDefault(l =>
                string.Equals(l.Caminho.Split('?')[0].TrimEnd('/'), baseLista, StringComparison.OrdinalIgnoreCase));
            if (lista != null) pares.Add((det, lista));
        }
        return pares;
    }

    public static string UrlDetalhe(string aUrlBase, string aCaminho, string aId) =>
        aUrlBase.TrimEnd('/') + Placeholder.Replace(aCaminho, Uri.EscapeDataString(aId), 1);

    /// O B recebeu o mesmo registro que o A? (2xx e corpo equivalente ou contendo o id)
    public static bool BRecebeuORegistro(RespostaHttp aRespA, RespostaHttp aRespB, string aId)
    {
        if (aRespB.Status is < 200 or >= 300 || string.IsNullOrWhiteSpace(aRespB.Corpo)) return false;
        if (SqliAnalise.Parecidas(aRespA, aRespB)) return true;
        // Mesmo id no corpo e um objeto (não lista vazia / mensagem genérica)
        return aRespB.Corpo.TrimStart().StartsWith('{') &&
               Regex.IsMatch(aRespB.Corpo, $@"""(?:id|codigo|guid)""\s*:\s*""?{Regex.Escape(aId)}""?\s*[,}}]", RegexOptions.IgnoreCase);
    }

    // ============================================================
    // EXECUÇÃO
    // ============================================================

    public static async Task<List<ResultadoValidacao>> ExecutarAsync(
        HttpClient aHttp, Alvo aAlvo, SessaoAlvo aSessaoA, SessaoAlvo aSessaoB, CancellationToken aCt)
    {
        var resultados = new List<ResultadoValidacao>();
        var urlBase = aAlvo.BaseRotas;
        var rotasGet = aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase) && (r.TipoRota == "Autenticada" || r.PermiteAtaque))
            .ToList();

        // 1) Listagens com cada perfil
        var idsPorLista = new Dictionary<string, (HashSet<string> A, HashSet<string> B)>(StringComparer.OrdinalIgnoreCase);
        foreach (var lista in rotasGet.Where(r => !Placeholder.IsMatch(r.Caminho)))
        {
            aCt.ThrowIfCancellationRequested();
            var url = urlBase + lista.Caminho;
            var ra = await GetAsync(aHttp, url, aSessaoA, aCt);
            var rb = await GetAsync(aHttp, url, aSessaoB, aCt);
            if (ra == null || rb == null || ra.Status is < 200 or >= 300) continue;

            var idsA = ExtrairIds(ra.Corpo);
            var idsB = rb.Status is >= 200 and < 300 ? ExtrairIds(rb.Corpo) : [];
            idsPorLista[lista.Caminho] = (idsA, idsB);

            if (aAlvo.CredencialLab2Isolada && idsA.Count > 0 && rb.Status is >= 200 and < 300 && idsA.SetEquals(idsB))
            {
                resultados.Add(new ResultadoValidacao
                {
                    TipoProva = TipoListagemCompartilhada,
                    Metodo = "GET",
                    Rota = lista.Caminho,
                    Conseguiu = true,
                    StatusHttp = rb.Status,
                    Impacto = "Critical",
                    Detalhe = $"🔴 Os dois perfis (empresas diferentes) receberam a MESMA listagem: {idsA.Count} registro(s) idênticos. " +
                              "A consulta não está filtrando pela empresa/cliente do usuário logado.",
                    Evidencia = $"Perfil A: {idsA.Count} ids · Perfil B: {idsB.Count} ids · exemplos: {string.Join(", ", idsA.Take(5))}",
                    Recomendacao = "Filtre TODA consulta pela empresa do usuário logado, lida do token (claim), nunca de parâmetro da tela: " +
                                   "WHERE EmpresaId = @EmpresaIdDoToken. Considere Row-Level Security no SQL Server.",
                });
            }
        }

        // 2) Detalhe de registros que só o A enxerga, aberto com o token do B
        foreach (var (detalhe, lista) in ParearRotas(rotasGet))
        {
            aCt.ThrowIfCancellationRequested();
            if (!idsPorLista.TryGetValue(lista.Caminho, out var ids)) continue;

            var exclusivosA = ids.A.Except(ids.B, StringComparer.OrdinalIgnoreCase).Take(MaxIdsPorRota).ToList();
            if (exclusivosA.Count == 0)
            {
                resultados.Add(new ResultadoValidacao
                {
                    TipoProva = TipoAcessoCruzado,
                    Metodo = "GET",
                    Rota = detalhe.Caminho,
                    Conseguiu = false,
                    Impacto = "Info",
                    Detalhe = ids.A.Count == 0
                        ? $"🟡 A listagem {lista.Caminho} veio vazia para o Perfil A: sem registro para testar."
                        : $"🟡 Os dois perfis enxergam os mesmos registros em {lista.Caminho}: não há registro exclusivo do A para testar. " +
                          "Use perfis de usuários/empresas diferentes, cada um com seus próprios dados.",
                });
                continue;
            }

            ResultadoValidacao? prova = null;
            var protegidos = new List<string>();
            foreach (var id in exclusivosA)
            {
                var url = UrlDetalhe(urlBase, detalhe.Caminho, id);
                var ra = await GetAsync(aHttp, url, aSessaoA, aCt);
                if (ra is not { Status: >= 200 and < 300 }) continue;   // nem o dono abre: não serve de prova
                var rb = await GetAsync(aHttp, url, aSessaoB, aCt);
                if (rb == null) continue;

                if (BRecebeuORegistro(ra, rb, id))
                {
                    prova = new ResultadoValidacao
                    {
                        TipoProva = TipoAcessoCruzado,
                        Metodo = "GET",
                        Rota = detalhe.Caminho,
                        Conseguiu = true,
                        StatusHttp = rb.Status,
                        Impacto = aAlvo.CredencialLab2Isolada ? "Critical" : "High",
                        Detalhe = $"🔴 O Perfil B abriu o registro {id}, que não aparece na listagem dele (só na do Perfil A). " +
                                  "A API confere se o usuário está logado, mas não se o registro é dele.",
                        Evidencia = $"GET {detalhe.Caminho.Replace(Placeholder.Match(detalhe.Caminho).Value, id)} · A: HTTP {ra.Status} ({ra.Corpo.Length} bytes) · " +
                                    $"B: HTTP {rb.Status} ({rb.Corpo.Length} bytes) · {Arquivos.Mascara.Truncar(rb.Corpo, 200)}",
                        Recomendacao = "Em toda rota com id, confira o dono antes de devolver: " +
                                       "SELECT ... WHERE Id = @Id AND EmpresaId = @EmpresaIdDoToken (ou UsuarioId). " +
                                       "Se não for dele, responda 404. Nunca confie só no id que veio na URL.",
                    };
                    break;
                }
                protegidos.Add($"{id}→{rb.Status}");
            }

            resultados.Add(prova ?? new ResultadoValidacao
            {
                TipoProva = TipoAcessoCruzado,
                Metodo = "GET",
                Rota = detalhe.Caminho,
                Conseguiu = false,
                Impacto = "Info",
                Detalhe = protegidos.Count > 0
                    ? $"🟢 O Perfil B foi barrado ao abrir registros do A ({string.Join(", ", protegidos)})."
                    : "🟡 Nem o Perfil A conseguiu abrir os registros da própria listagem: prova não executada.",
            });
        }

        return resultados;
    }

    private static async Task<RespostaHttp?> GetAsync(HttpClient aHttp, string aUrl, SessaoAlvo aSessao, CancellationToken aCt)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
            req.Headers.TryAddWithoutValidation(aSessao.Cabecalho, aSessao.Valor);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var resp = await aHttp.SendAsync(req, aCt);
            var corpo = await resp.Content.ReadAsStringAsync(aCt);
            return new RespostaHttp((int)resp.StatusCode, corpo.Length > 2_000_000 ? corpo[..2_000_000] : corpo, (int)sw.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            return null;
        }
    }
}
