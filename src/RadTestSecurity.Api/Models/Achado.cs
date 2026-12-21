namespace RadTestSecurity.Api.Models;

/// <summary>Achado persistente de um alvo. A chave (AlvoId+Etapa+Chave) é única.</summary>
public class Achado
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Etapa { get; set; } = "";
    public string Chave { get; set; } = "";
    public string Titulo { get; set; } = "";
    public string Severidade { get; set; } = "Medium";
    public string Confianca { get; set; } = "Heuristico";
    public string Status { get; set; } = "Aberto";
    public string? Cwe { get; set; }
    public string? VetorCvss { get; set; }
    public decimal? ScoreCvss { get; set; }
    public decimal? Epss { get; set; }
    public int Ocorrencias { get; set; } = 1;
    public string? Evidencia { get; set; }
    public string? Remediacao { get; set; }
    public string? Referencias { get; set; }
    public int? PrimeiroRunId { get; set; }
    public int? UltimoRunId { get; set; }
    public DateTime PrimeiraVez { get; set; }
    public DateTime UltimaVez { get; set; }
    public DateTime? ResolvidoEm { get; set; }
    public int? ResolvidoPorId { get; set; }
    public string? MotivoStatus { get; set; }
    /// <summary>Bloco D: marca de situação (ex.: SemControle). Coluna da migration 031; só gravada com Fidelidade:Achados.</summary>
    public string? Situacao { get; set; }
}

/// <summary>Perfis de execução. Quanto mais agressivo, mais coisa pode quebrar no alvo.</summary>
public static class PerfilVarredura
{
    public const string Passivo  = "Passivo";   // só observa: arquivos expostos + controles
    public const string Seguro   = "Seguro";    // + provas que não gravam, DAST, SQLi SELECT
    public const string Completo = "Completo";  // + teste de carga

    public static readonly string[] Todos = [Passivo, Seguro, Completo];

    /// <summary>Etapas permitidas no perfil.</summary>
    public static bool Permite(string aPerfil, string aEtapa) => aPerfil switch
    {
        Passivo  => aEtapa is "Recon" or "Arquivos" or "Checkagem",
        Seguro   => aEtapa is "Recon" or "Arquivos" or "Checkagem" or "Validacao" or "SqliLab" or "Dast",
        Completo => true,
        _ => false,
    };
}
