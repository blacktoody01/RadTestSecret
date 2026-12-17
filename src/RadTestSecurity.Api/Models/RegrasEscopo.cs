namespace RadTestSecurity.Api.Models;

/// <summary>Escopo efetivo de um alvo. Tudo que não estiver aqui é barrado.</summary>
public sealed record RegrasEscopo(
    IReadOnlyList<string> HostsPermitidos,
    bool PermitirPrivados,
    int MaxBytesResposta,
    int MaxSaltosRedirect,
    bool IgnorarCertificado);
