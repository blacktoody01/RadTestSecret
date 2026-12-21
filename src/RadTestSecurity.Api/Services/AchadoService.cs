using System.Text.Json;
using System.Transactions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Varredura;

namespace RadTestSecurity.Api.Services;

/// <summary>Regras de status puras (sem banco), para dar para testar.</summary>
public static class AchadoRegras
{
    public const int JustificativaMinima = 15;
    public static readonly string[] StatusValidos = ["Aberto", "Reincidente", "Corrigido", "FalsoPositivo", "Aceito"];

    public static void ValidarTransicao(string aStatusAtual, string aNovoStatus, string? aMotivo)
    {
        if (!StatusValidos.Contains(aNovoStatus))
            throw new InvalidOperationException($"Status inválido: {aNovoStatus}.");
        if (aStatusAtual == aNovoStatus)
            throw new InvalidOperationException($"O achado já está como {aNovoStatus}.");
        // Corrigido e FalsoPositivo exigem prova de que alguém olhou.
        if (aNovoStatus is "Corrigido" or "FalsoPositivo" && (aMotivo?.Trim().Length ?? 0) < JustificativaMinima)
            throw new InvalidOperationException(
                $"Explique em pelo menos {JustificativaMinima} caracteres por que o achado é {aNovoStatus.ToLower()}.");
    }
}

/// <summary>
/// Enriquece o achado com CWE, confiança e remediação, e grava.
/// A confiança é derivada da etapa: prova vale mais que engine, engine vale mais que julgamento.
/// </summary>
public static class AchadoClassificador
{
    public static (string Cwe, string Confianca, string? Remediacao) Classificar(string aEtapa, string aChave, string aTitulo)
    {
        var texto = $"{aChave} {aTitulo}";

        return aEtapa switch
        {
            "SqliLab" => ("CWE-89", "Confirmado",
                "Parametrizar a consulta (Dapper com objeto/@parâmetro) e revisar os filtros dinâmicos."),

            "Validacao" => aChave switch
            {
                var c when c.StartsWith("GravacaoSemAuth") => ("CWE-306", "Confirmado", "Exigir autenticação na escrita e conferir a autorização do registro."),
                var c when c.StartsWith("AcessoCruzado")     => ("CWE-639", "Confirmado", "Validar no servidor se o registro pertence ao usuário autenticado (não confiar no id da URL)."),
                var c when c.StartsWith("ListagemCompartilhada") => ("CWE-639", "Confirmado", "Filtrar a listagem pelo tenant do usuário autenticado."),
                var c when c.StartsWith("XssRefletido")      => ("CWE-79", "Confirmado", "Codificar a saída e/ou sanitizar a entrada; se renderizar HTML, usar política de sanitização."),
                var c when c.StartsWith("Ssti")              => ("CWE-1336", "Confirmado", "Não compilar template com texto do usuário, ou usar sandbox de template."),
                var c when c.StartsWith("EscalonamentoPrivilegio") => ("CWE-269", "Confirmado", "Aplicar autorização por papel em cada ação, não só no menu."),
                var c when c.StartsWith("Fuzzing")           => ("CWE-20", "Provavel", "Validar tipo, tamanho e formato de cada campo no servidor."),
                _ => ("CWE-306", "Confirmado", "Revisar a autorização do endpoint."),
            },

            "Arquivos" => texto.Contains(".env") || texto.Contains("SEGREDO") || texto.Contains("CHAVE") || texto.Contains("Senha")
                ? ("CWE-798", "Confirmado", "Remover o arquivo da publicação e rotacionar os segredos que estavam nele.")
                : texto.Contains("DEP") || texto.Contains("OSV") || texto.Contains("SG-") || texto.Contains("CVE")
                    ? ("CWE-1104", "Confirmado", "Atualizar a dependência para a versão corrigida indicada no achado.")
                    : ("CWE-538", "Confirmado", "Bloquear o caminho no servidor web (rewrite/deny) ou remover o arquivo da publicação."),

            "Dast" => ("CWE-16", "Provavel", "Ver o alerta do ZAP: cada vetor traz a remediação específica."),
            "Checkagem" => ("CWE-16", "Heuristico", "Ajustar a configuração apontada pelo controle."),
            "Carga" => ("CWE-400", "Confirmado", "Revisar o limite de recursos e o cache; investigar a rota mais lenta."),
            _ => ("CWE-16", "Heuristico", null),
        };
    }
}

/// <summary>Fidelidade D.3: achado novo de um módulo, pronto para gravar com as três evidências.</summary>
public sealed record AchadoNovo(int AlvoId, int RunId, string Etapa, string Chave, string Titulo, string Severidade, string Confianca);

public interface IAchadoService
{
    Task RegistrarAsync(int aAlvoId, int aRunId, IEnumerable<AchadoEtapa> aAchados);
    /// <summary>
    /// Fidelidade D.3: grava o achado e as três evidências (Baseline, Controle, Prova) numa transação só.
    /// Falhou qualquer uma das três → nada é gravado (nem o achado). Devolve o Id do achado.
    /// </summary>
    Task<int> RegistrarComEvidenciasAsync(AchadoNovo aAchado, string aEvidenciaBaseline, string aEvidenciaControle,
        string aEvidenciaProva, CancellationToken aCt);
    Task<int> FecharAusentesAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId);
    Task<List<Achado>> ListarAsync(int aAlvoId, string? aStatus, string? aSeveridade);
    Task<Dictionary<string, int>> ResumoAsync(int aAlvoId);
    Task<bool> MudarStatusAsync(int aId, string aStatus, string aMotivo, int aUsuarioId);
    Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId);
}

public class AchadoService(
    IAchadoRepository aRepo,
    IAlvoRepository aAlvoRepo,
    IAuditRepository aAuditRepo,
    IConfiguration? aConfig = null) : IAchadoService
{
    public async Task RegistrarAsync(int aAlvoId, int aRunId, IEnumerable<AchadoEtapa> aAchados)
    {
        // Bloco D (Fidelidade:Achados): exige Prova, Controle e Baseline; sem os três → Suspeita + SemControle.
        var exigirEvidencia = Fidelidade.Ligado(aConfig, Fidelidade.Achados);
        // D.3 (Fidelidade:Arquivos): achado de Arquivos que veio com as três evidências vai pelo caminho transacional.
        var arquivosD3 = Fidelidade.Ligado(aConfig, Fidelidade.Arquivos);

        foreach (var achado in aAchados)
        {
            if (arquivosD3 && achado.Etapa == "Arquivos" && DecisaoArquivos.TemTres(achado.Evidencias))
            {
                var ev = achado.Evidencias!;
                await RegistrarComEvidenciasAsync(
                    new AchadoNovo(aAlvoId, aRunId, achado.Etapa, achado.Chave, achado.Titulo, achado.Severidade,
                        achado.Confianca == RegraEvidencia.Suspeita ? RegraEvidencia.Suspeita : RegraEvidencia.Confirmado),
                    DecisaoArquivos.Conteudo(ev, PapelEvidencia.Baseline),
                    DecisaoArquivos.Conteudo(ev, PapelEvidencia.Controle),
                    DecisaoArquivos.Conteudo(ev, PapelEvidencia.Prova),
                    CancellationToken.None);
                continue;
            }

            var (cwe, confianca, remediacao) = AchadoClassificador.Classificar(achado.Etapa, achado.Chave, achado.Titulo);
            string? situacao = null;
            if (exigirEvidencia) (confianca, situacao) = RegraEvidencia.Avaliar(achado.Evidencias);

            var (id, _) = await aRepo.UpsertAsync(new Achado
            {
                AlvoId = aAlvoId,
                Etapa = achado.Etapa,
                Chave = Cortar(achado.Chave, 512),
                Titulo = Cortar(achado.Titulo, 512),
                Severidade = achado.Severidade,
                Confianca = confianca,
                Cwe = cwe,
                Remediacao = remediacao,
                UltimoRunId = aRunId,
                Situacao = situacao,
            });

            if (!exigirEvidencia) continue;
            await aRepo.AtualizarSituacaoAsync(id, situacao);
            foreach (var evidencia in achado.Evidencias ?? [])
                await aRepo.RegistrarEvidenciaPapelAsync(id, evidencia.Conteudo, evidencia.Papel, aRunId);
        }
    }

    public async Task<int> RegistrarComEvidenciasAsync(AchadoNovo aAchado, string aEvidenciaBaseline, string aEvidenciaControle,
        string aEvidenciaProva, CancellationToken aCt)
    {
        aCt.ThrowIfCancellationRequested();
        // Nunca grava segredo em claro: as três passam pelo mascaramento antes de qualquer INSERT.
        var baseline = SecretMasker.Mascarar(aEvidenciaBaseline);
        var controle = SecretMasker.Mascarar(aEvidenciaControle);
        var prova = SecretMasker.Mascarar(aEvidenciaProva);
        var (cwe, _, remediacao) = AchadoClassificador.Classificar(aAchado.Etapa, aAchado.Chave, aAchado.Titulo);
        var suspeita = aAchado.Confianca == RegraEvidencia.Suspeita;

        // Integridade: achado + três evidências + marca na mesma transação (conexões em sequência, sem promover a distribuída).
        using var transacao = new TransactionScope(TransactionScopeOption.Required,
            new TransactionOptions { IsolationLevel = IsolationLevel.ReadCommitted },
            TransactionScopeAsyncFlowOption.Enabled);

        var (id, _) = await aRepo.UpsertAsync(new Achado
        {
            AlvoId = aAchado.AlvoId,
            Etapa = aAchado.Etapa,
            Chave = Cortar(aAchado.Chave, 512),
            Titulo = Cortar(aAchado.Titulo, 512),
            Severidade = aAchado.Severidade,
            Confianca = aAchado.Confianca,
            Cwe = cwe,
            Remediacao = remediacao,
            UltimoRunId = aAchado.RunId,
            Situacao = suspeita ? RegraEvidencia.SemControle : null,
        });
        await aRepo.RegistrarEvidenciaPapelAsync(id, baseline, PapelEvidencia.Baseline, aAchado.RunId);
        await aRepo.RegistrarEvidenciaPapelAsync(id, controle, PapelEvidencia.Controle, aAchado.RunId);
        await aRepo.RegistrarEvidenciaPapelAsync(id, prova, PapelEvidencia.Prova, aAchado.RunId);
        // MarcarSemControle: Suspeita leva a marca; Confirmado limpa uma marca antiga.
        await aRepo.AtualizarSituacaoAsync(id, suspeita ? RegraEvidencia.SemControle : null);

        transacao.Complete();
        return id;
    }

    public Task<int> FecharAusentesAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId) =>
        aRepo.MarcarAusentesComoCorrigidosAsync(aAlvoId, aEtapas, aRunId);

    public async Task<List<Achado>> ListarAsync(int aAlvoId, string? aStatus, string? aSeveridade)
    {
        if (aSeveridade != null && aSeveridade is not ("Critical" or "High" or "Medium" or "Low" or "Info"))
            throw new InvalidOperationException($"Severidade inválida: {aSeveridade}.");
        if (aStatus != null && !AchadoRegras.StatusValidos.Contains(aStatus))
            throw new InvalidOperationException($"Status inválido: {aStatus}.");
        return await aRepo.ListarPorAlvoAsync(aAlvoId, aStatus, aSeveridade);
    }

    public Task<Dictionary<string, int>> ResumoAsync(int aAlvoId) => aRepo.ContagemPorSeveridadeAsync(aAlvoId);

    public async Task<bool> MudarStatusAsync(int aId, string aStatus, string aMotivo, int aUsuarioId)
    {
        var achado = await aRepo.BuscarAsync(aId) ?? throw new KeyNotFoundException($"Achado {aId} não encontrado.");
        AchadoRegras.ValidarTransicao(achado.Status, aStatus, aMotivo);

        var alvo = await aAlvoRepo.BuscarPorIdAsync(achado.AlvoId);
        var ok = await aRepo.MudarStatusAsync(aId, aStatus, aUsuarioId, aMotivo.Trim());
        if (ok)
            await aAuditRepo.RegistrarAsync(new AuditLog
            {
                UsuarioId = aUsuarioId,
                Acao = $"AchadoStatus:{aStatus}",
                AlvoId = achado.AlvoId,
                AlvoNome = alvo?.Nome,
                Detalhes = JsonSerializer.Serialize(new { achado.Id, achado.Etapa, achado.Chave, De = achado.Status, Para = aStatus, Motivo = aMotivo }),
            });
        return ok;
    }

    public Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId) => aRepo.EtapasComAchadoAbertoAsync(aAlvoId);

    private static string Cortar(string aTexto, int aMax) =>
        aTexto.Length <= aMax ? aTexto : aTexto[..aMax];
}
