namespace RadTestSecurity.Api.Dtos;

// ============================================================
// LAUDO DE PENTEST (CVSS v3.1)
// ============================================================
// DTOs do laudo estruturado gerado a partir dos achados de uma
// Checkagem ou de uma Varredura pré-produção. Tudo record (imutável).

/// <summary>Um achado do laudo, já classificado em CVSS v3.1.</summary>
public record AchadoDto(
    string Codigo,
    string Titulo,
    string Severidade,       // Critical | High | Medium | Low | Info
    double CvssScore,        // score base CVSS v3.1 (0.0–10.0)
    string CvssVetor,        // vetor CVSS v3.1 (ex.: CVSS:3.1/AV:N/AC:L/...)
    string Cwe,              // ex.: CWE-22  (ou "N/D" quando desconhecido)
    string Categoria,        // domínio do achado (Http, Api, Validação, Injeção SQL, ...)
    string Impacto,          // descrição do impacto / detalhe do achado
    string? Evidencia,
    string Remediacao,
    string Referencia);      // OWASP / CVE / referência externa

/// <summary>Contagem de achados por severidade e o maior score do laudo.</summary>
public record ResumoLaudoDto(
    int Total,
    int Critical,
    int High,
    int Medium,
    int Low,
    int Info,
    double MaiorScore);

/// <summary>Um motivo do veredito da varredura. Inclui bloqueios que não são achados de segurança
/// (ex.: desempenho/resiliência na etapa de Carga), para o laudo explicar por que reprovou.</summary>
public record MotivoVereditoDto(
    string Etapa,            // Checkagem | Validacao | SqliLab | Dast | Carga | Arquivos
    string Titulo,
    string Severidade,       // Critical | High | Medium | Low | Info
    string Nivel);           // Bloqueia | Ressalva | Informa

/// <summary>Laudo completo: metadados do alvo/run, resumo e lista de achados ordenada (mais grave primeiro).</summary>
public record LaudoDto(
    string Origem,            // "Checkagem" | "Varredura"
    int RunId,
    int AlvoId,
    string AlvoNome,
    string? AlvoUrl,
    string? Ambiente,
    string StatusExecucao,
    string? Veredito,         // varredura: Aprovado | Ressalvas | Reprovado
    int? ScoreSeguranca,      // checkagem: 0–100
    DateTime? IniciadoEm,
    DateTime? ConcluidoEm,
    DateTime GeradoEm,
    ResumoLaudoDto Resumo,
    IReadOnlyList<AchadoDto> Achados,
    IReadOnlyList<MotivoVereditoDto>? MotivosVeredito = null);
