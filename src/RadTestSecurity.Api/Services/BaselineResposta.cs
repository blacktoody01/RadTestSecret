using System.Collections.Concurrent;

namespace RadTestSecurity.Api.Services;

public enum ClassificacaoResposta { Real, Soft404, SemBaseline }

/// <summary>
/// Sonda um caminho inexistente por run e compara. Resposta igual ao baseline é
/// soft-404: o servidor respondeu 200 sem ter o arquivo.
/// </summary>
public sealed class BaselineResposta
{
    private readonly ConcurrentDictionary<string, (int Status, string Hash, int Tamanho, string? Tipo)> _porAlvo = new();

    public string CaminhoSonda(int aSeed) => $"/radtest-nao-existe-{aSeed:x8}";

    public void Registrar(int aAlvoId, int aStatus, string aCorpo, string? aContentType) =>
        _porAlvo[aAlvoId.ToString()] = (aStatus, NormalizadorCorpo.Hash(aCorpo), aCorpo.Length, aContentType);

    public ClassificacaoResposta Classificar(int aAlvoId, int aStatus, string aCorpo, string? aContentType)
    {
        if (!_porAlvo.TryGetValue(aAlvoId.ToString(), out var b)) return ClassificacaoResposta.SemBaseline;

        // SPA: mesmo Content-Type e mesmo corpo normalizado = fallback.
        if (aStatus == b.Status
            && string.Equals(aContentType, b.Tipo, StringComparison.OrdinalIgnoreCase)
            && NormalizadorCorpo.Hash(aCorpo) == b.Hash)
            return ClassificacaoResposta.Soft404;

        return ClassificacaoResposta.Real;
    }
}
