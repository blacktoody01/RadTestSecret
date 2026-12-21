namespace RadTestSecurity.Api.Services;

/// <summary>Fonte única de aleatoriedade do run. Sem isso dois runs nunca comparam.</summary>
public sealed class SeedRun(int aSeed)
{
    private readonly Random _rng = new(aSeed);
    public int Valor { get; } = aSeed;

    public int Proximo(int aMin, int aMax) { lock (_rng) return _rng.Next(aMin, aMax); }
    public string Escolher(IReadOnlyList<string> aLista) => aLista[Proximo(0, aLista.Count)];
}
