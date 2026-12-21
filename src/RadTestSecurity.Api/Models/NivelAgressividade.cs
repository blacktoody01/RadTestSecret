namespace RadTestSecurity.Api.Models;

/// <summary>
/// Forma de enum do PerfilVarredura (Passivo/Seguro/Completo) que o ContextoExecucao do bloco B
/// compara com &gt;=. Não é uma segunda matriz de permissões: o que cada nível permite continua
/// decidido só por PerfilVarredura.Permite / IAgressividadeGate.
/// </summary>
public enum NivelAgressividade { Passivo, Seguro, Completo }

public static class NivelAgressividadeConversao
{
    /// <summary>Perfil desconhecido vira Passivo (o mais restrito).</summary>
    public static NivelAgressividade DoPerfil(string? aPerfil) => aPerfil switch
    {
        PerfilVarredura.Completo => NivelAgressividade.Completo,
        PerfilVarredura.Seguro => NivelAgressividade.Seguro,
        _ => NivelAgressividade.Passivo,
    };
}
