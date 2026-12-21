using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Varredura;

/// <summary>Um achado de qualquer etapa, no mesmo formato. Chave = identifica o achado dentro da etapa (usada nas exceções).</summary>
/// <param name="Bloqueia">Força o nível (ex.: score abaixo do mínimo). null = decide pela severidade.</param>
/// <param name="Confianca">Bloco C/D: Confirmado | Suspeita (ou a confiança legada). null = não informado.</param>
/// <param name="Evidencias">Bloco D: evidências com papel (Prova, Controle, Baseline). null = o módulo não informou.</param>
public record AchadoEtapa(string Etapa, string Chave, string Titulo, string Severidade, bool? Bloqueia = null,
    string? Confianca = null, IReadOnlyList<EvidenciaPapel>? Evidencias = null);

/// <summary>Uma linha do veredito. Nivel: Bloqueia | Ressalva | Aceito.</summary>
public record Motivo(
    string Etapa,
    string Chave,
    string Titulo,
    string Severidade,
    string Nivel,
    bool Novo,
    string? Justificativa = null);

public record ResultadoEtapa(string Tipo, string Status, string? Resumo, List<AchadoEtapa> Achados);

public record ResultadoVeredito(string Veredito, List<Motivo> Motivos, int Bloqueios, int Ressalvas, int Aceitos);

/// <summary>
/// Converte o resultado de cada módulo para <see cref="AchadoEtapa"/>.
/// Tudo puro (sem banco), para dar para testar.
/// </summary>
public static class Normalizador
{
    private static readonly Dictionary<string, int> _peso = new()
    { ["Critical"] = 0, ["High"] = 1, ["Medium"] = 2, ["Low"] = 3, ["Info"] = 4 };

    /// <summary>Mesma chave aparece várias vezes (ex.: várias linhas do mesmo arquivo) → fica a mais grave.</summary>
    private static List<AchadoEtapa> Unicos(IEnumerable<AchadoEtapa> aAchados) =>
        aAchados.GroupBy(a => a.Chave)
            .Select(g => g.OrderBy(a => _peso.GetValueOrDefault(a.Severidade, 5)).First())
            .ToList();

    /// <summary>Tira o ":123" do fim (número de linha muda a cada edição; a exceção vale para o arquivo).</summary>
    public static string SemLinha(string aLocal)
    {
        var i = aLocal.LastIndexOf(':');
        return i > 1 && i < aLocal.Length - 1 && aLocal[(i + 1)..].All(char.IsDigit) ? aLocal[..i] : aLocal;
    }

    public static List<AchadoEtapa> DeRecon(RunRecon aRun) =>
        Unicos(aRun.Itens
            .Where(i => i.Severidade != "Info")
            .Select(i => new AchadoEtapa("Recon", $"{i.Tipo}|{i.Chave}",
                $"{i.Tipo}: {i.Detalhe ?? i.Chave}", i.Severidade)));

    public static List<AchadoEtapa> DeExploracao(RunExploracao aRun) =>
        Unicos(aRun.Passos
            .Where(p => p.Sucesso && p.Impacto != "Info")
            .Select(p => new AchadoEtapa("Exploracao", $"{p.Cadeia}|{p.Descricao}",
                $"Explorado: {p.Descricao}", p.Impacto)));

    public static List<AchadoEtapa> DeArquivos(RunArquivos aRun) =>
        Unicos(aRun.Achados
            .Where(a => a.Severidade != "Info")
            .Select(a => new AchadoEtapa("Arquivos", $"{a.RegraCodigo}|{SemLinha(a.Local)}", $"{a.Titulo} — {a.Local}", a.Severidade,
                // Fidelidade D.3: confiança e evidências decididas no módulo (nulas com a flag desligada).
                Confianca: a.Confianca, Evidencias: RadTestSecurity.Api.Services.DecisaoArquivos.EvidenciasDe(a))));

    public static List<AchadoEtapa> DeCheckagem(RunCheckagem aRun, IReadOnlyDictionary<string, string> aSeveridadeControle, PoliticaVarredura aPolitica)
    {
        var achados = aRun.Resultados
            .Where(r => r.Status is "Falhou" or "Aviso")
            .Select(r => new AchadoEtapa("Checkagem", r.ControleCodigo,
                $"{r.ControleCodigo} {r.NomeControle}" + (r.Status == "Aviso" ? " (aviso)" : ""),
                r.Status == "Aviso" ? "Low" : aSeveridadeControle.GetValueOrDefault(r.ControleCodigo, "Medium")))
            .ToList();

        if (aRun.ScoreSeguranca is { } score && score < aPolitica.ScoreMinimoCheckagem)
            achados.Add(new AchadoEtapa("Checkagem", "SCORE",
                $"Score de segurança {score} abaixo do mínimo {aPolitica.ScoreMinimoCheckagem}", "High", Bloqueia: true));

        return Unicos(achados);
    }

    public static List<AchadoEtapa> DeValidacao(RunValidacao aRun) =>
        Unicos(aRun.Resultados
            .Where(r => r.Conseguiu || r.TipoProva == "IndicadorDast")
            .Select(r => new AchadoEtapa("Validacao", $"{r.TipoProva}|{r.Metodo} {r.Rota}",
                r.TipoProva switch
                {
                    "GravacaoSemAuth" => $"Gravou sem login: {r.Metodo} {r.Rota}",
                    "LeituraSemAuth" => $"Leu dados sem login: {r.Metodo} {r.Rota}",
                    "Exposicao" => $"Exposto sem login: {r.Rota}",
                    "AcessoCruzado" => $"Um usuário abriu registro de outro (IDOR): {r.Metodo} {r.Rota}",
                    "ListagemCompartilhada" => $"Empresas diferentes veem a mesma listagem: {r.Metodo} {r.Rota}",
                    "Fuzzing" => $"Fuzzing · {(r.Detalhe ?? "falha").Split(':')[0]}: {r.Metodo} {r.Rota}",
                    "XssRefletido" => $"XSS refletido (marcador sem encoding): {r.Metodo} {r.Rota}",
                    "Ssti" => $"SSTI — template avaliou expressão injetada: {r.Metodo} {r.Rota}",
                    "EscalonamentoPrivilegio" => $"Escalonamento de privilégio (acesso a rota de admin): {r.Metodo} {r.Rota}",
                    _ => $"{r.TipoProva}: {r.Metodo} {r.Rota}",
                },
                r.TipoProva switch
                {
                    "GravacaoSemAuth" => "Critical",
                    // Leitura/token sem login: Crítico só quando vaza dado pessoal (o worker decide
                    // isso no Impacto). Dado público (menu, horário, tema, chave pública) vira Low e
                    // não entra no veredito — vira só alerta, não reprova.
                    "LeituraSemAuth" => r.Impacto,
                    "IndicadorDast" => "Medium",
                    _ => r.Impacto,
                })));

    public static List<AchadoEtapa> DeSqliLab(RunSqliLab aRun) =>
        Unicos(aRun.Resultados
            .Where(r => r.Conseguiu)
            .Select(r => new AchadoEtapa("SqliLab", $"{r.Categoria}|{r.Metodo} {r.Rota}",
                $"SQL Injection ({r.Categoria}) em {r.Metodo} {r.Rota}", "Critical")));

    public static List<AchadoEtapa> DeDast(RunDast aRun) =>
        Unicos(aRun.Alertas
            .Where(a => a.Severidade is not "Info")
            .Select(a => new AchadoEtapa("Dast", $"{a.Nome}|{a.Url}", $"{a.Nome} — {a.Url}", a.Severidade)));

    public static List<AchadoEtapa> DeCarga(RunCarga aRun, PoliticaVarredura aPolitica)
    {
        var achados = new List<AchadoEtapa>();

        // Distribuição de status HTTP (ex.: "429: 280 (97,0%) · 0 sem resposta: 8 (3,0%)"), para o
        // analista ver se o "erro" foi rate limit/sem-resposta (pode não ser falha real) ou 5xx de verdade.
        var distribuicao = AnaliseCarga.FormatarDistribuicao(aRun.StatusCodesJson);
        var sufixo = distribuicao.Length > 0 ? $" — distribuição de status: {distribuicao}" : "";

        if (aRun.Abortado)
            achados.Add(new("Carga", "ABORTADO", $"Teste de carga abortado: {aRun.MotivoAbort}{sufixo}", "High", Bloqueia: true));
        if (aRun.TaxaErro is { } erro && erro > aPolitica.MaxTaxaErroCarga)
            achados.Add(new("Carga", "TAXA_ERRO", $"Taxa de erro {erro:0.##}% acima do limite {aPolitica.MaxTaxaErroCarga:0.##}%{sufixo}", "High", Bloqueia: true));
        if (aRun.LatenciaP95Ms is { } p95 && p95 > aPolitica.MaxP95Ms)
            achados.Add(new("Carga", "P95", $"Latência p95 {p95} ms acima do limite {aPolitica.MaxP95Ms} ms", "Medium"));
        return achados;
    }
}

/// <summary>Decide Aprovado / Ressalvas / Reprovado. Sem banco, sem relógio global (recebe "agora").</summary>
public static class VereditoService
{
    public const int MaxMotivos = 300;

    public static ResultadoVeredito Avaliar(
        PoliticaVarredura aPolitica,
        IReadOnlyList<ResultadoEtapa> aEtapas,
        IReadOnlyList<ExcecaoAchado> aExcecoes,
        IReadOnlySet<string>? aChavesUltimaAprovada, // null = nunca houve versão aprovada: nada é marcado como novo
        DateTime aAgoraUtc,
        IReadOnlySet<string>? aFalsosPositivos = null,
        bool aSoConfirmadoReprova = false) // bloco C (Fidelidade:Veredito): só Confirmado dispara Crítico/Alto
    {
        var vigentes = aExcecoes
            .Where(e => e.Ativa && (e.ValidaAte == null || e.ValidaAte > aAgoraUtc))
            .ToList();

        var falsos = aFalsosPositivos ?? new HashSet<string>();

        // DAST gera ruído: até MaxDastHigh alertas High (não aceitos) ficam como ressalva
        var dastHighs = aEtapas.Where(e => e.Tipo == "Dast")
            .SelectMany(e => e.Achados)
            .Count(a => a.Severidade == "High" && !Aceito(a, vigentes) && !falsos.Contains($"{a.Etapa}|{a.Chave}")
                        && (!aSoConfirmadoReprova || Confirmado(a)));
        var dastHighBloqueia = dastHighs > aPolitica.MaxDastHigh;

        var motivos = new List<Motivo>();

        foreach (var etapa in aEtapas)
        {
            if (etapa.Status is not "Concluido")
            {
                var nivel = aPolitica.EtapaFalhaBloqueia ? "Bloqueia" : "Ressalva";
                motivos.Add(new Motivo(etapa.Tipo, $"ETAPA:{etapa.Tipo}",
                    $"Etapa {etapa.Tipo} não concluiu ({etapa.Status}): {etapa.Resumo}", "Info", nivel, false));
                continue;
            }

            foreach (var achado in etapa.Achados)
            {
                if (falsos.Contains($"{achado.Etapa}|{achado.Chave}")) continue; // descartado por humano

                var excecao = vigentes.FirstOrDefault(e => Casa(e, achado));
                if (excecao != null)
                {
                    motivos.Add(new Motivo(achado.Etapa, achado.Chave, achado.Titulo, achado.Severidade, "Aceito", false,
                        $"{excecao.Justificativa}" + (excecao.ValidaAte is { } ate ? $" (até {ate:dd/MM/yyyy})" : "")));
                    continue;
                }

                var nivel = achado.Bloqueia switch
                {
                    true => "Bloqueia",
                    false => "Ressalva",
                    null => achado.Severidade switch
                    {
                        "Critical" => "Bloqueia",
                        "High" when achado.Etapa == "Dast" => dastHighBloqueia ? "Bloqueia" : "Ressalva",
                        "High" => aPolitica.AltoBloqueia ? "Bloqueia" : "Ressalva",
                        "Medium" => "Ressalva",
                        _ => null,
                    },
                };
                if (nivel == null) continue; // Low/Info não entram no veredito

                // Bloco C: achado de Crítico/Alto que não reproduziu não reprova — vira ressalva explícita.
                // Provavel (DAST, Fuzzing: engine sem reprodução pelo RadTest) tem destino próprio: sempre
                // ressalva, nunca reprovação, com texto que não o confunde com achado instável.
                if (aSoConfirmadoReprova && achado.Bloqueia == null
                    && achado.Severidade is "Critical" or "High" && !Confirmado(achado))
                {
                    var motivo = achado.Confianca == "Provavel" ? ProvavelNaoReproduzido : SuspeitaNaoReproduziu;
                    motivos.Add(new Motivo(achado.Etapa, achado.Chave, $"{achado.Titulo} ({motivo})",
                        achado.Severidade, "Ressalva",
                        Novo: aChavesUltimaAprovada != null && !aChavesUltimaAprovada.Contains($"{achado.Etapa}|{achado.Chave}"),
                        Justificativa: motivo));
                    continue;
                }

                motivos.Add(new Motivo(achado.Etapa, achado.Chave, achado.Titulo, achado.Severidade, nivel,
                    Novo: aChavesUltimaAprovada != null && !aChavesUltimaAprovada.Contains($"{achado.Etapa}|{achado.Chave}")));
            }
        }

        var ordenados = motivos
            .OrderBy(m => m.Nivel switch { "Bloqueia" => 0, "Ressalva" => 1, _ => 2 })
            .ThenByDescending(m => m.Novo)
            .Take(MaxMotivos)
            .ToList();

        var veredito = motivos.Any(m => m.Nivel == "Bloqueia") ? "Reprovado"
            : motivos.Any(m => m.Nivel == "Ressalva") ? "Ressalvas"
            : "Aprovado";

        return new ResultadoVeredito(veredito, ordenados,
            motivos.Count(m => m.Nivel == "Bloqueia"), motivos.Count(m => m.Nivel == "Ressalva"), motivos.Count(m => m.Nivel == "Aceito"));
    }

    public const string SuspeitaNaoReproduziu = "suspeita, não reproduziu";
    public const string ProvavelNaoReproduzido = "provável (DAST/Fuzzing), não reproduzido";

    private static bool Confirmado(AchadoEtapa aAchado) => aAchado.Confianca == "Confirmado";

    private static bool Casa(ExcecaoAchado aExcecao, AchadoEtapa aAchado) =>
        aExcecao.Etapa == aAchado.Etapa && aExcecao.Chave == aAchado.Chave;

    private static bool Aceito(AchadoEtapa aAchado, List<ExcecaoAchado> aVigentes) =>
        aVigentes.Any(e => Casa(e, aAchado));
}
