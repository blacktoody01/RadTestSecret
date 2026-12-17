using System.Reflection;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Captura o que é constante pra qualquer execução (versão do binário, commit do build) —
/// o que varia por módulo (ZapVersao, RulesetVersao, Seed, NivelAgressividade) cada chamador
/// preenche à parte, por enquanto só FerramentaVersao/CommitSha estão automáticos (fase 8).
/// </summary>
public static class MetadadosReprodutibilidade
{
    private static readonly string _ferramentaVersao =
        Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "dev";

    // Definido no build/deploy (ex.: --build-arg ou variável de ambiente); "desconhecido" em dev local.
    private static readonly string _commitSha =
        Environment.GetEnvironmentVariable("RAD_GIT_COMMIT") ?? "desconhecido";

    public static Models.RunMetadados Capturar(string aRunTipo, int aRunId) => new()
    {
        RunTipo = aRunTipo,
        RunId = aRunId,
        FerramentaVersao = _ferramentaVersao,
        CommitSha = _commitSha,
    };
}
