namespace RadTestSecurity.Api.Services;

public sealed class OrcamentoEsgotadoException(string aModulo)
    : Exception($"Orçamento de requisições esgotado no módulo {aModulo}.") { }

/// <summary>
/// Teto de requisições por módulo e por run. Run limitado é run repetível.
/// </summary>
public sealed class OrcamentoRun
{
    private readonly Dictionary<string, int> _restante;
    private readonly int _total;
    private int _usado;

    public OrcamentoRun(IConfiguration aConfig)
    {
        _total = aConfig.GetValue("Fidelidade:OrcamentoTotal", 3000);
        _restante = aConfig.GetSection("Fidelidade:OrcamentoPorModulo")
            .Get<Dictionary<string, int>>() ?? [];
    }

    public int Usado => Volatile.Read(ref _usado);

    public void Consumir(string aModulo)
    {
        if (Interlocked.Increment(ref _usado) > _total)
            throw new OrcamentoEsgotadoException(aModulo);

        lock (_restante)
        {
            if (!_restante.TryGetValue(aModulo, out var saldo)) return;
            if (saldo <= 0) throw new OrcamentoEsgotadoException(aModulo);
            _restante[aModulo] = saldo - 1;
        }
    }
}
