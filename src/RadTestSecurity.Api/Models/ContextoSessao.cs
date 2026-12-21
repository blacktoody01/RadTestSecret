namespace RadTestSecurity.Api.Models;

/// <summary>
/// Identidade usada na requisição. Anônimo é o eixo que simula o cliente externo.
/// </summary>
public enum ContextoSessao { Anonimo, PerfilA, PerfilB }

public sealed record SessaoAlvo(string? Token, IReadOnlyDictionary<string, string> Cookies)
{
    public static SessaoAlvo Anonima { get; } =
        new(null, new Dictionary<string, string>());
}
