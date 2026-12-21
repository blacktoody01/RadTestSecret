using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Guarda as sessões do run e resolve o eixo. Sessão é preguiçosa: só faz login
/// quando um controle pede aquele eixo, para não gastar cota de login à toa.
/// </summary>
/// <remarks>
/// Adaptação: a especificação resolve <c>LoginAlvo</c> do container, mas LoginAlvo é estático
/// no código. O login por perfil passou para <see cref="ILoginAlvoPerfis"/>, que chama o
/// LoginAlvo existente. <c>SessaoAlvo</c> aqui é o record novo de Models (há outro
/// SessaoAlvo, antigo, em Services).
/// </remarks>
public sealed class ContextoExecucao(long aRunId, int aAlvoId, NivelAgressividade aNivel,
                                      IServiceProvider aProvider)
{
    private readonly Dictionary<ContextoSessao, Models.SessaoAlvo> _cache = new();
    private readonly SemaphoreSlim _trava = new(1, 1);

    public long RunId => aRunId;
    public int AlvoId => aAlvoId;
    public NivelAgressividade Nivel => aNivel;

    public async Task<Models.SessaoAlvo> SessaoAsync(ContextoSessao aEixo, CancellationToken aCt)
    {
        if (aEixo == ContextoSessao.Anonimo) return Models.SessaoAlvo.Anonima;

        await _trava.WaitAsync(aCt);
        try
        {
            if (_cache.TryGetValue(aEixo, out var existente)) return existente;

            var login = aProvider.GetRequiredService<ILoginAlvoPerfis>();
            var sessao = await login.EntrarAsync(aAlvoId, aEixo == ContextoSessao.PerfilA ? 1 : 2, aCt)
                         ?? throw new InvalidOperationException($"Perfil {aEixo} não autenticou no alvo.");
            _cache[aEixo] = sessao;
            return sessao;
        }
        finally { _trava.Release(); }
    }

    /// <summary>Eixos que fazem sentido para o controle, dado o nível e as credenciais cadastradas.</summary>
    public ContextoSessao[] Eixos(bool aTemCredencial)
    {
        var lista = new List<ContextoSessao> { ContextoSessao.Anonimo };
        if (aTemCredencial && Nivel >= NivelAgressividade.Seguro)
        {
            lista.Add(ContextoSessao.PerfilA);
            if (Nivel >= NivelAgressividade.Completo) lista.Add(ContextoSessao.PerfilB);
        }
        return [.. lista];
    }

    /// <summary>
    /// Motivo de um eixo não rodar (null = roda). Texto gravado em NaoAplicavelMotivo.
    /// </summary>
    public string? MotivoNaoAplicavel(ContextoSessao aEixo, bool aTemCredencial)
    {
        if (Eixos(aTemCredencial).Contains(aEixo)) return null;
        if (!aTemCredencial) return "sem credencial";
        return Nivel == NivelAgressividade.Passivo ? "nível Passivo" : $"nível {Nivel}";
    }
}
