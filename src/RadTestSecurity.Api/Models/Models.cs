namespace RadTestSecurity.Api.Models;

public class Usuario
{
    public int Id { get; set; }
    public string Nome { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string SenhaHash { get; set; } = string.Empty;
    public string Papel { get; set; } = "Viewer"; // Viewer | Analista | Admin
    public bool Ativo { get; set; } = true;
    public DateTime CriadoEm { get; set; }
    public DateTime? AlteradoEm { get; set; }
    public int TentativasFalhas { get; set; }
    public DateTime? BloqueadoAte { get; set; }
    public int TokenVersion { get; set; }
}

public class Conector
{
    public int Id { get; set; }
    public string Codigo { get; set; } = string.Empty;
    public string Nome { get; set; } = string.Empty;
    public string? Descricao { get; set; }
    public bool Ativo { get; set; } = true;
}

public class Alvo
{
    public int Id { get; set; }
    public string Nome { get; set; } = string.Empty;
    public string CodigoInterno { get; set; } = string.Empty;
    public string UrlBase { get; set; } = string.Empty;

    /// <summary>
    /// Endereço ao qual as rotas são somadas. A UrlBase às vezes é a página de login (…/login?redirect=…):
    /// sem isto, "/api/x" virava "…/login/api/x" e todo teste batia em 404.
    /// </summary>
    public string BaseRotas => CalcularBaseRotas(UrlBase);

    private static readonly System.Text.RegularExpressions.Regex _segmentoDePagina = new(
        @"^(login|logon|signin|sign-in|entrar|acesso|auth|home|inicio|início)$|\.(html?|aspx?|php|jsp)$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    public static string CalcularBaseRotas(string aUrl)
    {
        var url = (aUrl ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url.TrimEnd('/');
        var segmentos = u.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (segmentos.Count > 0 && _segmentoDePagina.IsMatch(Uri.UnescapeDataString(segmentos[^1])))
            segmentos.RemoveAt(segmentos.Count - 1);
        return u.GetLeftPart(UriPartial.Authority) + (segmentos.Count > 0 ? "/" + string.Join('/', segmentos) : "");
    }

    public string Ambiente { get; set; } = "Dev"; // Dev | Homolog | Cliente
    public string Tipo { get; set; } = "ApiEFront"; // ApiEFront | ApiSeparada | FrontEstatico | Generico
    public int ConectorId { get; set; }
    public string HealthPath { get; set; } = "/health";
    public string? SwaggerUrl { get; set; }
    public bool AutorizadoParaCarga { get; set; } = false;
    public int RpsMaximo { get; set; } = 50;
    public string? TokenAutorizacaoDono { get; set; }
    public string? CredencialLabUsuario { get; set; }
    public string? CredencialLabSenhaHash { get; set; }
    // Perfil B: segunda conta de laboratório para o teste de autorização (IDOR)
    public string? CredencialLab2Usuario { get; set; }
    public string? CredencialLab2SenhaHash { get; set; }
    /// Perfis de empresas/clientes diferentes: não deveriam ver os mesmos registros.
    public bool CredencialLab2Isolada { get; set; }

    // Modo-teste de homologação: segredo compartilhado com o app-alvo para pular captcha + portão de versão (428).
    // Guardado em TEXTO PURO de propósito: LoginAlvo é estático e não tem acesso ao protector de criptografia,
    // então lê o header direto do Alvo sem exigir mudança nos chamadores.
    // ATENÇÃO: segredo SÓ de homologação, rotacionável, NUNCA reusado em produção. Ver docs/modo-teste-homolog.md.
    public string? ModoTesteHeaderNome { get; set; }   // ex.: X-RadTest-ModoTeste
    public string? ModoTesteToken { get; set; }        // segredo compartilhado com o app-alvo em homolog
    public bool Ativo { get; set; } = true;
    public DateTime CriadoEm { get; set; }
    public DateTime? AlteradoEm { get; set; }
    public int? CriadoPorId { get; set; }

    // navegação
    public List<AlvoRota> Rotas { get; set; } = [];
    public Conector? ConectorNav { get; set; }
}

public class AlvoRota
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Metodo { get; set; } = "GET";
    public string Caminho { get; set; } = string.Empty;
    public string TipoRota { get; set; } = "Publica"; // Publica | Autenticada
    public bool PermiteCarga { get; set; } = false;
    public bool PermiteAtaque { get; set; } = false;
    public string? Descricao { get; set; }
}

public class Playbook
{
    public int Id { get; set; }
    public string Nome { get; set; } = string.Empty;
    public string? Descricao { get; set; }
    public string TipoApp { get; set; } = string.Empty;
    public bool Ativo { get; set; } = true;
    public List<PlaybookControle> Controles { get; set; } = [];
}

public class PlaybookControle
{
    public int Id { get; set; }
    public int PlaybookId { get; set; }
    public string ControleCodigo { get; set; } = string.Empty;
    public string Nome { get; set; } = string.Empty;
    public string Categoria { get; set; } = string.Empty;
    public string? Descricao { get; set; }
    public string Severidade { get; set; } = "Medium";
    public bool Habilitado { get; set; } = true;
    public int Ordem { get; set; }
}

public class RunCheckagem
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public int? PlaybookId { get; set; }
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public int? ScoreSeguranca { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public string? Observacoes { get; set; }
    public List<ResultadoControle> Resultados { get; set; } = [];
}

public class ResultadoControle
{
    public long Id { get; set; }
    public int RunCheckagemId { get; set; }
    public string ControleCodigo { get; set; } = string.Empty;
    public string NomeControle { get; set; } = string.Empty;
    public string Categoria { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty; // Passou | Falhou | Aviso | Pulado (+ NaoAplicavel | Incompleto com Fidelidade)
    public string? Detalhe { get; set; }
    public string? Evidencia { get; set; }
    public string? Recomendacao { get; set; }
    public int? DuracaoMs { get; set; }
    public DateTime ColetadoEm { get; set; }
    /// <summary>Bloco B: Anonimo | PerfilA | PerfilB (só preenchido com Fidelidade:Checks).</summary>
    public string? Eixo { get; set; }
    public string? NaoAplicavelMotivo { get; set; }
}

public class RunDast
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public string? ZapContextId { get; set; }
    public string? ZapScanId { get; set; }
    public string? VetoresSolicitados { get; set; } // JSON array
    public int? TotalAlertas { get; set; }
    public int? AlertasCritical { get; set; }
    public int? AlertasHigh { get; set; }
    public int? AlertasMedium { get; set; }
    public int? AlertasLow { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public string? RelatorioUrl { get; set; }
    public List<AlertaDast> Alertas { get; set; } = [];
}

public class AlertaDast
{
    public long Id { get; set; }
    public int RunDastId { get; set; }
    public int? ZapAlertId { get; set; }
    public string Nome { get; set; } = string.Empty;
    public string Categoria { get; set; } = string.Empty;
    public string Severidade { get; set; } = "Medium";
    public string Url { get; set; } = string.Empty;
    public string? Parametro { get; set; }
    public string? Evidencia { get; set; }
    public string? Solucao { get; set; }
    public string? Referencia { get; set; }
    public int? CweId { get; set; }
    public int? WascId { get; set; }
    public DateTime CriadoEm { get; set; }
}

public class RunCarga
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Perfil { get; set; } = "Fumaca"; // Fumaca | Homolog | Pico | Custom
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public int VusConfigurado { get; set; } = 5;
    public int VusMaximo { get; set; } = 5;
    public int DuracaoSegundos { get; set; } = 60;
    public decimal LimiarAbortErro { get; set; } = 10m;
    public long? TotalRequests { get; set; }
    public decimal? TaxaErro { get; set; }
    public decimal? RpsMedio { get; set; }
    public int? LatenciaP50Ms { get; set; }
    public int? LatenciaP95Ms { get; set; }
    public int? LatenciaP99Ms { get; set; }
    public bool Abortado { get; set; }
    public string? MotivoAbort { get; set; }
    // Distribuição de status HTTP ({"codigo":contagem}, "0" = exceção/timeout/sem resposta).
    // Ver Checks/AnaliseCarga.cs para leitura e classificação (429=rate limit, 5xx=erro real, 0=sem resposta).
    public string? StatusCodesJson { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public bool ConfirmouProducao { get; set; }
    public List<AmostraLatencia> Amostras { get; set; } = [];
}

public class AmostraLatencia
{
    public long Id { get; set; }
    public int RunCargaId { get; set; }
    public int Segundo { get; set; }
    public int P50Ms { get; set; }
    public int P95Ms { get; set; }
    public int P99Ms { get; set; }
    public decimal Rps { get; set; }
    public decimal TaxaErro { get; set; }
    public DateTime ColetadoEm { get; set; }
}

public class AuditLog
{
    public long Id { get; set; }
    public int? UsuarioId { get; set; }
    public string? UsuarioEmail { get; set; }
    public string Acao { get; set; } = string.Empty;
    public int? AlvoId { get; set; }
    public string? AlvoNome { get; set; }
    public int? RunId { get; set; }
    public string? RunTipo { get; set; }
    public string? Ip { get; set; }
    public string? Detalhes { get; set; }
    public DateTime OcorreuEm { get; set; }
}

public class Configuracao
{
    public string Chave { get; set; } = string.Empty;
    public string Valor { get; set; } = string.Empty;
    public string? Descricao { get; set; }
    public DateTime? AlteradoEm { get; set; }
    public int? AlteradoPorId { get; set; }
}

/// <summary>Linha única da tabela ProxySaidaConfig. A senha fica cifrada (Data Protection).</summary>
public class ProxySaidaConfig
{
    public bool Habilitado { get; set; }
    public string? Url { get; set; }
    public string? Usuario { get; set; }
    public string? SenhaCifrada { get; set; }
    public DateTime? AlteradoEm { get; set; }
    public int? AlteradoPorId { get; set; }
}

public class RunValidacao
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public int? TotalProvas { get; set; }
    public int ConseguiuLer { get; set; }
    public int ConseguiuGravar { get; set; }
    public int Exposicoes { get; set; }
    public int IndicadoresInjecao { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<ResultadoValidacao> Resultados { get; set; } = [];
}

public class ResultadoValidacao
{
    public long Id { get; set; }
    public int RunValidacaoId { get; set; }
    public string TipoProva { get; set; } = string.Empty;
    public string Metodo { get; set; } = "GET";
    public string Rota { get; set; } = string.Empty;
    public bool Conseguiu { get; set; }
    public int? StatusHttp { get; set; }
    public string? Detalhe { get; set; }
    public string? Evidencia { get; set; }
    public string? Recomendacao { get; set; }
    public string Impacto { get; set; } = "Info";
    public DateTime ColetadoEm { get; set; }
}

public class HistoricoJob
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string AlvoNome { get; set; } = string.Empty;
    public string Tipo { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public int Progresso { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public string? Resumo { get; set; }
}

public class RunSqliLab
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Modo { get; set; } = "Select"; // Select | Insert
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public int? TotalTentativas { get; set; }
    public int Vulneraveis { get; set; }
    public int Seguros { get; set; }
    public int Erros { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<ResultadoSqliLab> Resultados { get; set; } = [];
}

public class ResultadoSqliLab
{
    public long Id { get; set; }
    public int RunSqliLabId { get; set; }
    public string Categoria { get; set; } = string.Empty; // UnionBased | BooleanBased | ErrorBased | TimeBased | StackedQuery | CommentInjection
    public string Metodo { get; set; } = "GET";
    public string Rota { get; set; } = string.Empty;
    public string? Parametro { get; set; }
    public string Payload { get; set; } = string.Empty;
    public bool Conseguiu { get; set; }
    public int? StatusHttp { get; set; }
    public int? TempoRespostaMs { get; set; }
    public string? Detalhe { get; set; }
    public string? Evidencia { get; set; }
    public string? Recomendacao { get; set; }
    public string Impacto { get; set; } = "Info";
    public DateTime ColetadoEm { get; set; }
}

public class RunArquivos
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public bool VarrerSite { get; set; } = true;
    public bool VarrerCodigo { get; set; }
    public string? OrigemCodigo { get; set; } // Pasta | Zip
    public string? CaminhoCodigo { get; set; }
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public int TotalVerificados { get; set; }
    public int Criticos { get; set; }
    public int Altos { get; set; }
    public int Medios { get; set; }
    public int Baixos { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<AchadoArquivo> Achados { get; set; } = [];
}

public class AchadoArquivo
{
    public long Id { get; set; }
    public int RunArquivosId { get; set; }
    public string Frente { get; set; } = "Site"; // Site | Codigo
    public string RegraCodigo { get; set; } = string.Empty;
    public string Titulo { get; set; } = string.Empty;
    public string Local { get; set; } = string.Empty;
    public string Severidade { get; set; } = "Info";
    public string? Evidencia { get; set; }
    public string? PorQue { get; set; }
    public string? ComoCorrigir { get; set; }
    public DateTime ColetadoEm { get; set; }

    // Fidelidade D.3 (migration 035, só com Fidelidade:Arquivos): confiança decidida no módulo e as
    // três evidências já mascaradas. Nulos com a flag desligada.
    public string? Confianca { get; set; }
    public string? MotivoConfianca { get; set; }
    public string? EvidenciaBaseline { get; set; }
    public string? EvidenciaControle { get; set; }
    public string? EvidenciaProva { get; set; }
}

public class PoliticaVarredura
{
    public int Id { get; set; }
    public string Nome { get; set; } = "Padrão";
    public int ScoreMinimoCheckagem { get; set; } = 80;
    public bool AltoBloqueia { get; set; } = true;
    public int MaxDastHigh { get; set; } = 2;
    public decimal MaxTaxaErroCarga { get; set; } = 2m;
    public int MaxP95Ms { get; set; } = 2000;
    public bool RodarRecon { get; set; } = true;
    public bool RodarExploracao { get; set; } = true;
    public bool RodarArquivos { get; set; } = true;
    public bool RodarCheckagem { get; set; } = true;
    public bool RodarValidacao { get; set; } = true;
    public bool RodarSqliLab { get; set; } = true;
    public bool RodarDast { get; set; } = true;
    public bool RodarCarga { get; set; } = true;
    public bool EtapaFalhaBloqueia { get; set; }
    public bool PararNoPrimeiroBloqueio { get; set; }
    public DateTime? AlteradoEm { get; set; }
    public int? AlteradoPorId { get; set; }
}

public class RunVarredura
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public int PoliticaId { get; set; }
    public string PoliticaJson { get; set; } = "{}";
    public string? Versao { get; set; }
    public string Origem { get; set; } = "Manual"; // Manual | CI | Reteste
    public string Perfil { get; set; } = PerfilVarredura.Completo;
    public string Status { get; set; } = "Aguardando";
    public int Progresso { get; set; }
    public string? EtapaAtual { get; set; }
    public string? Veredito { get; set; } // Aprovado | Ressalvas | Reprovado
    public int Bloqueios { get; set; }
    public int Ressalvas { get; set; }
    public int Aceitos { get; set; }
    public string? MotivosJson { get; set; }
    public string? ResumoNarrativa { get; set; }
    public DateTime IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
    public int IniciadoPorId { get; set; }
    public List<VarreduraEtapa> Etapas { get; set; } = [];
}

public class VarreduraEtapa
{
    public int Id { get; set; }
    public int RunVarreduraId { get; set; }
    public int Ordem { get; set; }
    public string Tipo { get; set; } = string.Empty; // Arquivos | Checkagem | Validacao | SqliLab | Dast | Carga
    public int? RunId { get; set; }
    public string Status { get; set; } = "Pendente"; // Pendente | Rodando | Concluido | Erro | Pulada | Cancelado
    public string? Resumo { get; set; }
    public int Bloqueios { get; set; }
    public int Ressalvas { get; set; }
    public DateTime? IniciadoEm { get; set; }
    public DateTime? ConcluidoEm { get; set; }
}

public class ExcecaoAchado
{
    public int Id { get; set; }
    public int AlvoId { get; set; }
    public string Etapa { get; set; } = string.Empty;
    public string Chave { get; set; } = string.Empty;
    public string Titulo { get; set; } = string.Empty;
    public string Justificativa { get; set; } = string.Empty;
    public DateTime? ValidaAte { get; set; }
    public bool Ativa { get; set; } = true;
    public DateTime CriadoEm { get; set; }
    public int CriadoPorId { get; set; }
    public DateTime? RevogadoEm { get; set; }
    public int? RevogadoPorId { get; set; }
}
