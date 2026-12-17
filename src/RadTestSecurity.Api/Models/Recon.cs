namespace RadTestSecurity.Api.Models;

public class RunRecon
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Profundidade { get; set; } = ProfundidadeRecon.Padrao;
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public string? HostPrincipal { get; set; }
    public string? IpPrincipal { get; set; }
    public int TotalItens { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<ReconItem> Itens { get; set; } = [];
}

public class ReconItem
{
    public int Id { get; set; }
    public int RunReconId { get; set; }
    public string Tipo { get; set; } = "";
    public string Chave { get; set; } = "";
    public string? Valor { get; set; }
    public string? Detalhe { get; set; }
    public string Severidade { get; set; } = "Info";
    public string? Evidencia { get; set; }
}

public static class ProfundidadeRecon
{
    public const string Basico = "Basico";   // só observa: DNS, CT, TLS, headers (cabe no perfil Passivo)
    public const string Padrao = "Padrao";   // + portas comuns, subdomínios por lista, painéis
    public const string Amplo  = "Amplo";    // + portas 1-1024, enumeração de cifras completa

    public static readonly string[] Todas = [Basico, Padrao, Amplo];

    public static string DoPerfil(string aPerfil) => aPerfil switch
    {
        PerfilVarredura.Passivo => Basico,
        PerfilVarredura.Seguro  => Padrao,
        _                       => Amplo,
    };
}

/// <summary>Portas com serviço conhecido. Banco e cache expostos pesam mais que um serviço web.</summary>
public static class PortasConhecidas
{
    public static readonly int[] Comuns =
    [
        21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445, 465, 587, 636,
        993, 995, 1433, 1521, 3000, 3306, 3389, 5432, 5601, 5672, 5900,
        6379, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 27017,
    ];

    private static readonly Dictionary<int, (string Servico, string Severidade)> _mapa = new()
    {
        [1433]  = ("MSSQL", "High"),
        [3306]  = ("MySQL", "High"),
        [5432]  = ("PostgreSQL", "High"),
        [27017] = ("MongoDB", "High"),
        [6379]  = ("Redis", "High"),
        [9200]  = ("Elasticsearch", "High"),
        [5601]  = ("Kibana", "Medium"),
        [15672] = ("RabbitMQ (gestão)", "Medium"),
        [5672]  = ("RabbitMQ (AMQP)", "Low"),
        [21]    = ("FTP", "Medium"),
        [23]    = ("Telnet", "Medium"),
        [3389]  = ("RDP", "Medium"),
        [5900]  = ("VNC", "Medium"),
        [445]   = ("SMB", "Medium"),
        [389]   = ("LDAP", "Medium"),
        [1521]  = ("Oracle", "High"),
        [22]    = ("SSH", "Low"),
        [25]    = ("SMTP", "Low"),
    };

    public static (string Servico, string Severidade) Classificar(int aPorta) =>
        _mapa.TryGetValue(aPorta, out var v) ? v : ("desconhecido", "Low");
}
