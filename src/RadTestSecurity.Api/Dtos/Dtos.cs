namespace RadTestSecurity.Api.Dtos;

// ============================================================
// AUTH
// ============================================================

public record LoginRequestDto(string Email, string Senha);

public record LoginResponseDto(
    string Token,
    string Nome,
    string Email,
    string Papel,
    DateTime ExpiraEm
);

// ============================================================
// ALVO
// ============================================================

public record AlvoCreateDto(
    string Nome,
    string? CodigoInterno,     // ignorado: o código é gerado no servidor (001, 002...)
    string UrlBase,
    string Ambiente,
    string Tipo,
    int ConectorId,
    string HealthPath,
    string? SwaggerUrl,
    bool AutorizadoParaCarga,
    int RpsMaximo,
    string? TokenAutorizacaoDono,
    string? CredencialLabUsuario,
    string? CredencialLabSenha,  // será criptografada no service (CredencialLabProtector)
    string? CredencialLab2Usuario = null,   // Perfil B (teste de autorização)
    string? CredencialLab2Senha = null,
    bool CredencialLab2Isolada = false,
    string? ModoTesteHeaderNome = null,     // modo-teste homolog: nome do header secreto (ex.: X-RadTest-ModoTeste)
    string? ModoTesteToken = null           // modo-teste homolog: segredo (texto puro, só homolog)
);

public record AlvoUpdateDto(
    string Nome,
    string UrlBase,
    string Ambiente,
    string Tipo,
    int ConectorId,
    string HealthPath,
    string? SwaggerUrl,
    bool AutorizadoParaCarga,
    int RpsMaximo,
    string? TokenAutorizacaoDono,
    string? CredencialLabUsuario,
    string? CredencialLabSenha,
    string? CredencialLab2Usuario = null,
    string? CredencialLab2Senha = null,
    bool CredencialLab2Isolada = false,
    string? ModoTesteHeaderNome = null,     // modo-teste homolog: nome do header secreto (ex.: X-RadTest-ModoTeste)
    string? ModoTesteToken = null           // modo-teste homolog: segredo (texto puro, só homolog)
);

public record AlvoDto(
    int Id,
    string Nome,
    string CodigoInterno,
    string UrlBase,
    string Ambiente,
    string Tipo,
    int ConectorId,
    string ConectorNome,
    string HealthPath,
    string? SwaggerUrl,
    bool AutorizadoParaCarga,
    int RpsMaximo,
    bool Ativo,
    DateTime CriadoEm,
    List<AlvoRotaDto> Rotas,
    string? CredencialLabUsuario = null,   // senhas nunca saem: só se existe
    bool TemSenhaLab = false,
    string? CredencialLab2Usuario = null,
    bool TemSenhaLab2 = false,
    bool CredencialLab2Isolada = false
);

public record AlvoRotaDto(
    int Id,
    string Metodo,
    string Caminho,
    string TipoRota,
    bool PermiteCarga,
    bool PermiteAtaque,
    string? Descricao
);

public record AlvoRotaCreateDto(
    string Metodo,
    string Caminho,
    string TipoRota,
    bool PermiteCarga,
    bool PermiteAtaque,
    string? Descricao
);

public record ImportarRotasDto(string Conteudo);

// ============================================================
// CHECKAGEM
// ============================================================

public record IniciarCheckagemDto(
    int AlvoId,
    int? PlaybookId,
    string? Observacoes
);

public record RunCheckagemDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    int? PlaybookId,
    string Status,
    int Progresso,
    int? ScoreSeguranca,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<ResultadoControleDto> Resultados
);

public record ResultadoControleDto(
    long Id,
    string ControleCodigo,
    string NomeControle,
    string Categoria,
    string Status,
    string? Detalhe,
    string? Evidencia,
    string? Recomendacao,
    int? DuracaoMs
);

// ============================================================
// DAST
// ============================================================

public record IniciarDastDto(
    int AlvoId,
    List<string> Vetores,      // SQLi | XSS | CSRF | JWT | IDOR | BizLogic | PathTraversal | Misconfig
    string Modo,               // Rapido | Completo
    bool ConfirmacaoExplicita, // deve ser true
    List<int>? RotaIds = null, // rotas deste alvo escolhidas no ambiente
    string? Perfil = null      // Passivo | Seguro | Completo (fase 9); default depende do ambiente do alvo
);

public record TentativaDescobertaDto(
    string Url,
    int Status,
    string Detalhe
);

public record DescobertaRotasDto(
    string AlvoNome,
    string Ambiente,
    string UrlBase,
    string? Fonte,
    int Novas,
    int JaExistiam,
    List<AlvoRotaDto> Rotas,
    string? Mensagem = null,
    List<TentativaDescobertaDto>? Tentativas = null
);

public record RunDastDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string Status,
    int Progresso,
    List<string> Vetores,
    int? TotalAlertas,
    int? AlertasCritical,
    int? AlertasHigh,
    int? AlertasMedium,
    int? AlertasLow,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    string? RelatorioUrl,
    List<AlertaDastDto> Alertas
);

public record AlertaDastDto(
    long Id,
    string Nome,
    string Categoria,
    string Severidade,
    string Url,
    string? Parametro,
    string? Evidencia,
    string? Solucao,
    string? Referencia,
    int? CweId
);

// ============================================================
// CARGA
// ============================================================

public record IniciarCargaDto(
    int AlvoId,
    string Perfil,
    int? VusCustom,
    int? DuracaoSegundosCustom,
    decimal? LimiarAbortErroCustom,
    bool ConfirmouProducao,
    bool ConfirmacaoExplicita = false
);

public record RunCargaDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string Perfil,
    string Status,
    int Progresso,
    int VusMaximo,
    int DuracaoSegundos,
    long? TotalRequests,
    decimal? TaxaErro,
    decimal? RpsMedio,
    int? LatenciaP50Ms,
    int? LatenciaP95Ms,
    int? LatenciaP99Ms,
    bool Abortado,
    string? MotivoAbort,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<AmostraLatenciaDto> Amostras,
    string? DistribuicaoStatus = null  // ex.: "200: 712 (71,2%) · 429: 280 (28,0%)" — ver AnaliseCarga
);

public record AmostraLatenciaDto(
    int Segundo,
    int P50Ms,
    int P95Ms,
    int P99Ms,
    decimal Rps,
    decimal TaxaErro
);

// ============================================================
// DASHBOARD
// ============================================================

public record DashboardDto(
    int? ScoreSegurancaAtual,
    int? ScorePerformanceAtual,
    List<UltimoJobDto> UltimosJobs,
    int AlertasAbertos,
    int AlertasCritical,
    int AlertasHigh
);

public record UltimoJobDto(
    int Id,
    string Tipo,     // Checkagem | Dast | Carga
    string AlvoNome,
    string Status,
    DateTime IniciadoEm,
    string? Resumo
);

// ============================================================
// CONFIGURAÇÃO
// ============================================================

public record ConfiguracaoDto(string Chave, string Valor, string? Descricao);
public record AlterarConfiguracaoDto(string Valor);

// Proxy residencial de saída (modo de teste de rate limit por IP)
public record ProxySaidaDto(bool Habilitado, string? Url, string? Usuario, bool TemSenha);
/// <param name="Senha">null = mantém a senha atual; "" = apaga; qualquer outra = troca.</param>
public record SalvarProxySaidaDto(bool Habilitado, string? Url, string? Usuario, string? Senha);
public record TesteProxyDto(bool Ok, int? StatusHttp, string? IpSaida, string? Erro, long DuracaoMs);

// ============================================================
// PLAYBOOK
// ============================================================

public record PlaybookDto(
    int Id,
    string Nome,
    string? Descricao,
    string TipoApp,
    List<PlaybookControleDto> Controles
);

public record PlaybookControleDto(
    int Id,
    string ControleCodigo,
    string Nome,
    string Categoria,
    string? Descricao,
    string Severidade,
    bool Habilitado,
    int Ordem
);

// ============================================================
// HISTÓRICO
// ============================================================

public record IniciarValidacaoDto(
    int AlvoId,
    bool ConfirmacaoExplicita,
    bool ConfirmouProducao
);

public record RunValidacaoDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string Status,
    int Progresso,
    int? TotalProvas,
    int ConseguiuLer,
    int ConseguiuGravar,
    int Exposicoes,
    int IndicadoresInjecao,
    string? ResumoNarrativa,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<ResultadoValidacaoDto> Resultados
);

public record ResultadoValidacaoDto(
    long Id,
    string TipoProva,
    string Metodo,
    string Rota,
    bool Conseguiu,
    int? StatusHttp,
    string? Detalhe,
    string? Evidencia,
    string? Recomendacao,
    string Impacto
);

public record ExecutarProvaDto(int AlvoId);

public record ProvaNavegadorDto(
    int AlvoId,
    string AlvoNome,
    string UrlBase,
    string UrlPagina,
    int StatusPagina,
    DateTime ColetadoEm,
    string Resumo,
    bool PodePromover,
    List<HeaderProvaDto> Headers,
    List<RotaProvaDto> Rotas
);

public record HeaderProvaDto(
    string Nome,
    string? Valor,
    string Esperado,
    bool Presente,
    string Impacto
);

public record RotaProvaDto(
    string Metodo,
    string Caminho,
    int StatusHttp,
    bool LeuDado,
    string Detalhe,
    string? Evidencia
);

public record HistoricoJobDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string Tipo,
    string Status,
    int Progresso,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    string? Resumo
);

// ============================================================
// SQL INJECTION LAB
// ============================================================

public record IniciarSqliLabDto(
    int AlvoId,
    string Modo,               // Select | Insert
    bool ConfirmacaoExplicita,
    bool ConfirmouGravacao,    // obrigatório quando Modo == Insert
    List<int>? RotaIds = null  // rotas específicas (null = todas com PermiteAtaque)
);

public record RunSqliLabDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string Modo,
    string Status,
    int Progresso,
    int? TotalTentativas,
    int Vulneraveis,
    int Seguros,
    int Erros,
    string? ResumoNarrativa,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<ResultadoSqliLabDto> Resultados
);

public record ResultadoSqliLabDto(
    long Id,
    string Categoria,
    string Metodo,
    string Rota,
    string? Parametro,
    string Payload,
    bool Conseguiu,
    int? StatusHttp,
    int? TempoRespostaMs,
    string? Detalhe,
    string? Evidencia,
    string? Recomendacao,
    string Impacto
);

// ============================================================
// ARQUIVOS SENSÍVEIS
// ============================================================

public record RunArquivosDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    bool VarrerSite,
    bool VarrerCodigo,
    string? OrigemCodigo,
    string? CaminhoCodigo,
    string Status,
    int Progresso,
    int TotalVerificados,
    int Criticos,
    int Altos,
    int Medios,
    int Baixos,
    string? ResumoNarrativa,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<AchadoArquivoDto> Achados
);

public record AchadoArquivoDto(
    long Id,
    string Frente,
    string RegraCodigo,
    string Titulo,
    string Local,
    string Severidade,
    string? Evidencia,
    string? PorQue,
    string? ComoCorrigir
);

// ============================================================
// VARREDURA PRÉ-PRODUÇÃO
// ============================================================

public record VarreduraEtapaDto(
    int Ordem,
    string Tipo,
    int? RunId,
    string Status,
    string? Resumo,
    int Bloqueios,
    int Ressalvas
);

public record RunVarreduraDto(
    int Id,
    int AlvoId,
    string AlvoNome,
    string? Versao,
    string Origem,
    string Perfil,
    string Status,
    int Progresso,
    string? EtapaAtual,
    string? Veredito,
    int Bloqueios,
    int Ressalvas,
    int Aceitos,
    string? ResumoNarrativa,
    DateTime IniciadoEm,
    DateTime? ConcluidoEm,
    List<VarreduraEtapaDto> Etapas,
    List<RadTestSecurity.Api.Varredura.Motivo> Motivos,
    RadTestSecurity.Api.Models.PoliticaVarredura? Politica
);

public record CriarExcecaoDto(
    int AlvoId,
    string Etapa,
    string Chave,
    string Titulo,
    string Justificativa,
    int? DiasValidade   // padrão 90; máx. 365
);
