namespace RadTestSecurity.Api.Services;

public sealed record ResultadoConfirmacao(bool Confirmado, string Assinatura);

/// <summary>
/// Repete a prova duas vezes, com 1s de intervalo, e compara a assinatura
/// normalizada. Só o que reproduz vira Confirmado; o resto fica Suspeita.
/// </summary>
public static class ConfirmadorAchado
{
    public static async Task<ResultadoConfirmacao> ConfirmarAsync(
        Func<CancellationToken, Task<(int Status, string Corpo)>> aProva, CancellationToken aCt)
    {
        var assinaturas = new List<string>();
        for (var i = 0; i < 2; i++)
        {
            if (i > 0) await Task.Delay(1000, aCt);
            var (status, corpo) = await aProva(aCt);
            assinaturas.Add($"{status}|{NormalizadorCorpo.Hash(corpo)}");
        }

        var estavel = assinaturas.Distinct().Count() == 1;
        return new ResultadoConfirmacao(estavel, assinaturas[0]);
    }
}
