using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Fase 9: "nível de agressividade" já existe no projeto como PerfilVarredura
/// (Passivo/Seguro/Completo) e já gateia VarreduraService/Recon/AchadoController por etapa —
/// isto só dá a ele o nome e a forma de interface que o roadmap pede (IAgressividadeGate),
/// sem duplicar a lógica provada. Não criei um enum/matriz paralelos: dois lugares decidindo
/// "o que é permitido neste nível" é como um vira falso-permitido e o outro falso-bloqueado.
/// </summary>
public interface IAgressividadeGate
{
    bool Permite(string aPerfil, string aModulo);

    /// <summary>Perfil default quando o chamador não informou nenhum: Cliente nunca começa em Completo.</summary>
    string PerfilPadrao(string aAmbiente);
}

public sealed class AgressividadeGate : IAgressividadeGate
{
    public bool Permite(string aPerfil, string aModulo) => PerfilVarredura.Permite(aPerfil, aModulo);

    public string PerfilPadrao(string aAmbiente) =>
        aAmbiente == "Cliente" ? PerfilVarredura.Passivo : PerfilVarredura.Completo;
}
