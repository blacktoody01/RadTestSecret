namespace RadTestSecurity.Api.Services;

/// <summary>
/// Bloco E: consome o orçamento do módulo a cada requisição que sai pelo HttpClient.
/// Guarda a primeira OrcamentoEsgotadoException, porque alguns controles engolem exceção de
/// rede — quem orquestra confere <see cref="Esgotado"/> depois de cada controle.
/// </summary>
public sealed class OrcamentoHandler(OrcamentoRun aOrcamento, string aModulo, HttpMessageHandler aInterno)
    : DelegatingHandler(aInterno)
{
    private OrcamentoEsgotadoException? _esgotado;

    public OrcamentoEsgotadoException? Esgotado => Volatile.Read(ref _esgotado);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage aRequest, CancellationToken aCt)
    {
        try { aOrcamento.Consumir(aModulo); }
        catch (OrcamentoEsgotadoException ex)
        {
            Interlocked.CompareExchange(ref _esgotado, ex, null);
            throw;
        }
        return base.SendAsync(aRequest, aCt);
    }
}
