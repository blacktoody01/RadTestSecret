using System.Text.Json;

namespace RadTestSecurity.Api.Checks;

/// <summary>
/// Lê e classifica a distribuição de status HTTP de uma execução de Carga (NBomber). Serve para distinguir
/// um "erro" real (5xx — bug do servidor sob carga) de uma rejeição controlada (429 rate limit, por exemplo)
/// ou de ruído do próprio teste (0 = exceção/timeout/conexão recusada, sem resposta do servidor).
/// Tudo puro (sem rede, sem banco), para dar para testar.
/// </summary>
public static class AnaliseCarga
{
    /// <summary>Código-sentinela usado para exceção/timeout (nenhuma resposta HTTP chegou).</summary>
    public const int SemResposta = 0;

    public static Dictionary<int, long>? Desserializar(string? aJson)
    {
        if (string.IsNullOrWhiteSpace(aJson)) return null;
        try { return JsonSerializer.Deserialize<Dictionary<int, long>>(aJson); }
        catch (JsonException) { return null; }
    }

    public static string Serializar(IReadOnlyDictionary<int, long> aContagens) =>
        JsonSerializer.Serialize(aContagens);

    /// <summary>Classifica um status code para explicar o que ele significa num teste de carga.</summary>
    public static string Classificar(int aCodigo) => aCodigo switch
    {
        SemResposta => "sem resposta (timeout/conexão recusada)",
        >= 200 and < 300 => "sucesso",
        429 => "rate limit (rejeição controlada)",
        >= 500 and < 600 => "erro do servidor",
        >= 400 and < 500 => "rejeição do cliente/alvo",
        _ => "outro",
    };

    /// <summary>
    /// Distribuição legível, ordenada por frequência (ex.: "200: 712 (71,2%) · 429: 280 (28,0%) ·
    /// 0 sem resposta: 8 (0,8%)"). Usa só os 5 códigos mais frequentes para não poluir o laudo.
    /// </summary>
    public static string FormatarDistribuicao(string? aJson, int aMaxCodigos = 5)
    {
        var contagens = Desserializar(aJson);
        if (contagens == null || contagens.Count == 0) return "";

        var total = contagens.Values.Sum();
        if (total == 0) return "";

        var partes = contagens
            .OrderByDescending(kv => kv.Value)
            .Take(aMaxCodigos)
            .Select(kv =>
            {
                var pct = (double)kv.Value / total * 100;
                var rotulo = kv.Key == SemResposta ? "0 sem resposta" : kv.Key.ToString();
                return $"{rotulo}: {kv.Value} ({pct:0.0}%)";
            });

        return string.Join(" · ", partes);
    }

    /// <summary>
    /// O erro predominante é uma rejeição controlada (429/5xx intencional) ou falta de resposta
    /// (possível ruído do próprio teste de carga), em vez de um 5xx genuíno do servidor? Usa-se para
    /// não tratar automaticamente toda taxa de erro alta como falha de resiliência comprovada.
    /// </summary>
    public static bool ErroPredominanteESemRespostaOuRateLimit(string? aJson)
    {
        var contagens = Desserializar(aJson);
        if (contagens == null || contagens.Count == 0) return false;

        // "Erro" aqui é o mesmo critério do NBomber: qualquer status fora da faixa 2xx.
        var naoSucesso = contagens.Where(kv => kv.Key is < 200 or >= 300).ToList();
        if (naoSucesso.Count == 0) return false;

        var totalNaoSucesso = naoSucesso.Sum(kv => kv.Value);
        if (totalNaoSucesso == 0) return false;

        var semRespostaOuRateLimit = naoSucesso
            .Where(kv => kv.Key is SemResposta or 429)
            .Sum(kv => kv.Value);

        return (double)semRespostaOuRateLimit / totalNaoSucesso > 0.5;
    }
}
