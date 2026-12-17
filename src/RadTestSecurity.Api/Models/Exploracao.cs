namespace RadTestSecurity.Api.Models;

public class RunExploracao
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public string? CadeiasJson { get; set; }
    public int TotalPassos { get; set; }
    public int Sucesso { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<ExploracaoPasso> Passos { get; set; } = [];
}

public class ExploracaoPasso
{
    public int Id { get; set; }
    public int RunExploracaoId { get; set; }
    public string Cadeia { get; set; } = "";
    public int Ordem { get; set; }
    public string Descricao { get; set; } = "";
    public bool Sucesso { get; set; }
    public int? StatusHttp { get; set; }
    public string? Evidencia { get; set; }
    public string Impacto { get; set; } = "Info";
    public DateTime ColetadoEm { get; set; }
}

public static class CadeiasExploracao
{
    public const string SegredoExposto = "SegredoExposto";
    public const string JwtForjado     = "JwtForjado";
    public const string IdorMassa      = "IdorMassa";
    public const string PortaBanco     = "PortaBanco";
    public const string PainelAberto   = "PainelAberto";

    public static readonly string[] Todas =
        [SegredoExposto, JwtForjado, IdorMassa, PortaBanco, PainelAberto];
}
