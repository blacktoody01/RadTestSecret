namespace RadTestSecurity.Api.Models;

/// <summary>Fase 8: o que é preciso pra reproduzir exatamente uma execução depois.</summary>
public class RunMetadados
{
    public string RunTipo { get; set; } = "";
    public int RunId { get; set; }
    public string? FerramentaVersao { get; set; }
    public string? CommitSha { get; set; }
    public string? ZapVersao { get; set; }
    public string? RulesetVersao { get; set; }
    public long? Seed { get; set; }
    public string? NivelAgressividade { get; set; }
}
