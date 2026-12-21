using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Varredura;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// Orquestra a varredura pré-produção: dispara cada módulo pelo seu próprio service (mesmas travas
/// de segurança da tela), espera terminar, normaliza os achados e no fim dá o veredito.
/// Uma etapa que não pode rodar (sem rotas autorizadas, ZAP ausente...) fica "Pulada" e vira ressalva.
/// </summary>
public class VarreduraWorker(
    IServiceScopeFactory aScopeFactory,
    IConfiguration aConfig,
    ILogger<VarreduraWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    private static readonly TimeSpan IntervaloConsulta = TimeSpan.FromSeconds(3);
    // Incompleto (bloco E) só aparece com Fidelidade ligada: orçamento estourado no módulo.
    private static readonly HashSet<string> StatusFinais = ["Concluido", "Erro", "Cancelado", "Abortado", "Incompleto"];

    /// <summary>Status da etapa a partir do status final do módulo. Incompleto fica Incompleto (nunca Concluido).</summary>
    internal static string StatusEtapa(string? aStatusModulo) => aStatusModulo switch
    {
        "Concluido" or "Abortado" => "Concluido",
        "Incompleto" => "Incompleto",
        _ => "Erro",
    };
    public static readonly List<string> VetoresDast = ["SQLi", "XSS", "CSRF", "JWT", "IDOR", "BizLogic", "PathTraversal", "Misconfig"];

    protected override TipoJob Tipo => TipoJob.Varredura;
    protected override int Concorrencia => 1;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private TimeSpan Limite(string aTipo) => aTipo switch
    {
        "Recon" => TimeSpan.FromMinutes(25),
        "Arquivos" => TimeSpan.FromMinutes(20),
        "Checkagem" => TimeSpan.FromMinutes(15),
        "Validacao" => TimeSpan.FromMinutes(20),
        "SqliLab" => TimeSpan.FromMinutes(45),
        "Dast" => TimeSpan.FromSeconds(int.Parse(aConfig["Dast:TimeoutSegundos"] ?? "600")) + TimeSpan.FromMinutes(5),
        "Exploracao" => TimeSpan.FromMinutes(20),
        "Carga" => TimeSpan.FromMinutes(15),
        _ => TimeSpan.FromMinutes(15),
    };

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IVarreduraRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();

        RunVarredura? run = null;
        try
        {
            run = await repo.BuscarAsync(aRunId);
            if (run == null || run.Status is not ("Aguardando" or "Rodando")) return;
            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId)
                ?? throw new InvalidOperationException("Alvo não encontrado.");
            var politica = JsonSerializer.Deserialize<PoliticaVarredura>(run.PoliticaJson) ?? new PoliticaVarredura();
            var mapaSeveridade = await repo.MapaSeveridadeControlesAsync();
            var excecoes = await repo.ListarExcecoesAsync(alvo.Id, aSoAtivas: true);
            var achadoRepo = scope.ServiceProvider.GetRequiredService<IAchadoRepository>();
            var achadoService = scope.ServiceProvider.GetRequiredService<IAchadoService>();
            var falsos = await achadoRepo.ChavesFalsosPositivosAsync(alvo.Id);
            // Bloco C (Fidelidade:Veredito): só achado Confirmado dispara Crítico/Alto no veredito.
            var soConfirmado = Fidelidade.Ligado(aConfig, Fidelidade.Veredito);

            var resultados = new List<ResultadoEtapa>();
            var cancelado = false;
            var total = run.Etapas.Count;

            for (var i = 0; i < total; i++)
            {
                var etapa = run.Etapas[i];
                if (await repo.StatusAsync(aRunId) == "Cancelado") { cancelado = true; break; }
                await repo.AtualizarProgressoAsync(aRunId, Pct(i, 0, total), "Rodando", etapa.Tipo);

                // 1) Dispara (Arquivos já foi disparado na criação, por causa do .zip)
                if (etapa.Status == "Pendente")
                {
                    try
                    {
                        etapa.RunId = await IniciarEtapaAsync(scope.ServiceProvider, etapa.Tipo, alvo, run);
                        etapa.Status = "Rodando";
                        etapa.IniciadoEm = DateTime.UtcNow;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException)
                    {
                        etapa.Status = "Pulada";
                        etapa.Resumo = ex.Message;
                        etapa.ConcluidoEm = DateTime.UtcNow;
                    }
                    await repo.AtualizarEtapaAsync(etapa);
                }

                // 2) Espera terminar
                if (etapa.Status == "Rodando" && etapa.RunId is { } runModulo)
                {
                    var (statusFinal, foiCancelado) = await AguardarAsync(scope.ServiceProvider, repo, aRunId, etapa, runModulo, i, total, aCt);
                    if (foiCancelado)
                    {
                        etapa.Status = "Cancelado";
                        etapa.Resumo = "Varredura cancelada.";
                        etapa.ConcluidoEm = DateTime.UtcNow;
                        await repo.AtualizarEtapaAsync(etapa);
                        cancelado = true;
                        break;
                    }

                    // 3) Lê o resultado do módulo
                    var (achados, resumo) = statusFinal == null
                        ? ([], $"Tempo esgotado ({Limite(etapa.Tipo).TotalMinutes:0} min). A execução #{runModulo} continua no módulo.")
                        : await LerResultadoAsync(scope.ServiceProvider, repo, etapa.Tipo, runModulo, politica, mapaSeveridade);
                    if (soConfirmado) achados = ComConfianca(achados, Fidelidade.Ligado(aConfig, Fidelidade.Achados));

                    etapa.Status = StatusEtapa(statusFinal);
                    etapa.Resumo = Cortar(resumo, 1000);
                    etapa.ConcluidoEm = DateTime.UtcNow;
                    resultados.Add(new ResultadoEtapa(etapa.Tipo, etapa.Status, etapa.Resumo, achados));
                    await achadoService.RegistrarAsync(alvo.Id, aRunId, achados);
                }
                else
                {
                    resultados.Add(new ResultadoEtapa(etapa.Tipo, etapa.Status, etapa.Resumo, []));
                }

                // Placar da etapa sozinha (para a tela)
                var parcial = VereditoService.Avaliar(politica, [resultados[^1]], excecoes, null, DateTime.UtcNow, falsos, soConfirmado);
                etapa.Bloqueios = parcial.Bloqueios;
                etapa.Ressalvas = parcial.Ressalvas;
                await repo.AtualizarEtapaAsync(etapa);

                if (politica.PararNoPrimeiroBloqueio && etapa.Bloqueios > 0)
                {
                    foreach (var resto in run.Etapas.Skip(i + 1).Where(e => e.Status == "Pendente"))
                    {
                        resto.Status = "Pulada";
                        resto.Resumo = $"Não rodou: a etapa {etapa.Tipo} já reprovou (política: parar no primeiro bloqueio).";
                        await repo.AtualizarEtapaAsync(resto);
                    }
                    break;
                }
            }

            if (cancelado)
            {
                foreach (var resto in run.Etapas.Where(e => e.Status is "Pendente" or "Rodando"))
                {
                    resto.Status = "Cancelado";
                    resto.Resumo ??= "Não rodou: varredura cancelada.";
                    resto.ConcluidoEm = DateTime.UtcNow;
                    await repo.AtualizarEtapaAsync(resto);
                }
                run.Status = "Cancelado";
                run.ResumoNarrativa = "Varredura cancelada antes do fim. Sem veredito.";
                await repo.ConcluirAsync(run);
                return;
            }

            // 4) Veredito
            var anterior = await repo.MotivosUltimaAprovadaAsync(alvo.Id, aRunId);
            var chavesAnteriores = anterior == null
                ? null
                : (JsonSerializer.Deserialize<List<Motivo>>(anterior) ?? []).Select(m => $"{m.Etapa}|{m.Chave}").ToHashSet();

            // Fecha o que estava aberto e não reapareceu (só nas etapas que rodaram de verdade)
            var etapasRodadas = resultados.Where(r => r.Status == "Concluido").Select(r => r.Tipo).ToList();
            await achadoService.FecharAusentesAsync(alvo.Id, etapasRodadas, aRunId);

            var resultado = VereditoService.Avaliar(politica, resultados, excecoes, chavesAnteriores, DateTime.UtcNow, falsos, soConfirmado);
            run.Status = "Concluido";
            run.Veredito = resultado.Veredito;
            run.Bloqueios = resultado.Bloqueios;
            run.Ressalvas = resultado.Ressalvas;
            run.Aceitos = resultado.Aceitos;
            run.MotivosJson = JsonSerializer.Serialize(resultado.Motivos);
            run.ResumoNarrativa = MontarNarrativa(run, resultado);
            await repo.ConcluirAsync(run);

            aLogger.LogInformation("Varredura {Id} alvo {Alvo} versão {Versao}: {Veredito} (bloq={B} ress={R} aceitos={A})",
                aRunId, alvo.Nome, run.Versao, run.Veredito, run.Bloqueios, run.Ressalvas, run.Aceitos);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            aLogger.LogError(ex, "Erro no VarreduraWorker RunId={RunId}", aRunId);
            if (run != null)
            {
                run.Status = "Erro";
                run.Veredito = null;
                run.ResumoNarrativa = ex is InvalidOperationException ? ex.Message : "Erro inesperado na varredura. Veja o log da API.";
                await repo.ConcluirAsync(run);
            }
        }
    }

    // ============================================================
    // DISPARO
    // ============================================================

    private static async Task<int> IniciarEtapaAsync(IServiceProvider aSp, string aTipo, Alvo aAlvo, RunVarredura aRun)
    {
        var uid = aRun.IniciadoPorId;
        var producao = aAlvo.Ambiente == "Cliente";
        var obs = $"Varredura #{aRun.Id}" + (aRun.Versao is { Length: > 0 } v ? $" · versão {v}" : "");
        return aTipo switch
        {
            "Recon" => await aSp.GetRequiredService<IReconService>().IniciarAsync(
                new IniciarReconForm { AlvoId = aAlvo.Id, Profundidade = ProfundidadeRecon.DoPerfil(aRun.Perfil), ConfirmacaoExplicita = true },
                uid, null),
            "Arquivos" => await aSp.GetRequiredService<IArquivosService>().IniciarAsync(
                new IniciarArquivosForm { AlvoId = aAlvo.Id, VarrerSite = true }, uid, null),
            "Checkagem" => await aSp.GetRequiredService<ICheckService>().IniciarCheckagemAsync(
                new Dtos.IniciarCheckagemDto(aAlvo.Id, null, obs), uid),
            "Validacao" => await aSp.GetRequiredService<IValidacaoService>().IniciarValidacaoAsync(
                new Dtos.IniciarValidacaoDto(aAlvo.Id, ConfirmacaoExplicita: true, ConfirmouProducao: producao), uid),
            "SqliLab" => await aSp.GetRequiredService<ISqliLabService>().IniciarSqliLabAsync(
                new Dtos.IniciarSqliLabDto(aAlvo.Id, "Select", ConfirmacaoExplicita: true, ConfirmouGravacao: false), uid),
            "Dast" => await aSp.GetRequiredService<IDastService>().IniciarDastAsync(
                new Dtos.IniciarDastDto(aAlvo.Id, VetoresDast, "Rapido", ConfirmacaoExplicita: true), uid),
            "Exploracao" => await aSp.GetRequiredService<IExploracaoService>().IniciarAsync(
                new IniciarExploracaoForm { AlvoId = aAlvo.Id, ConfirmacaoExplicita = true }, uid, null),
            "Carga" => await aSp.GetRequiredService<ICargaService>().IniciarCargaAsync(
                new Dtos.IniciarCargaDto(aAlvo.Id, "Fumaca", null, null, null, ConfirmouProducao: producao, ConfirmacaoExplicita: true), uid),
            _ => throw new InvalidOperationException($"Etapa desconhecida: {aTipo}"),
        };
    }

    /// <summary>Devolve (status final do módulo, cancelado). Status null = tempo esgotado.</summary>
    private async Task<(string? Status, bool Cancelado)> AguardarAsync(
        IServiceProvider aSp, IVarreduraRepository aRepo, int aRunId, VarreduraEtapa aEtapa, int aRunModulo,
        int aIndice, int aTotal, CancellationToken aCt)
    {
        var limite = (aEtapa.IniciadoEm ?? DateTime.UtcNow) + Limite(aEtapa.Tipo);
        while (DateTime.UtcNow < limite)
        {
            aCt.ThrowIfCancellationRequested();

            if (await aRepo.StatusAsync(aRunId) == "Cancelado")
            {
                try
                {
                    if (aEtapa.Tipo == "Dast") await aSp.GetRequiredService<IDastService>().CancelarAsync(aRunModulo);
                    if (aEtapa.Tipo == "Carga") await aSp.GetRequiredService<ICargaService>().CancelarAsync(aRunModulo);
                }
                catch (Exception ex) { aLogger.LogWarning(ex, "Não consegui cancelar {Tipo} #{Id}", aEtapa.Tipo, aRunModulo); }
                return (null, true);
            }

            var st = await aRepo.StatusModuloAsync(aEtapa.Tipo, aRunModulo);
            if (st == null) return ("Erro", false);
            if (StatusFinais.Contains(st.Value.Status)) return (st.Value.Status, false);

            await aRepo.AtualizarProgressoAsync(aRunId, Pct(aIndice, st.Value.Progresso, aTotal), "Rodando", aEtapa.Tipo);
            await Task.Delay(IntervaloConsulta, aCt);
        }
        return (null, false);
    }

    // ============================================================
    // RESULTADO DE CADA MÓDULO
    // ============================================================

    /// <summary>
    /// Bloco C: garante Confianca em todo achado antes do veredito. O que o módulo não informou
    /// recebe a confiança que o AchadoClassificador já grava em dbo.Achado (Confirmado = provado;
    /// Provavel/Heuristico não são reprodução e contam como suspeita no veredito).
    /// </summary>
    /// <param name="aExigirEvidencia">
    /// Bloco D (Fidelidade:Achados): a confiança vem da regra de três evidências — a mesma que o
    /// AchadoService usa para gravar —, para o veredito e o achado persistido não divergirem.
    /// </param>
    internal static List<AchadoEtapa> ComConfianca(List<AchadoEtapa> aAchados, bool aExigirEvidencia = false) =>
        aAchados.Select(a => aExigirEvidencia
                // D.3: o que o módulo já decidiu como Suspeita continua Suspeita, mesmo com as três evidências.
                ? a with { Confianca = a.Confianca == RegraEvidencia.Suspeita ? RegraEvidencia.Suspeita : RegraEvidencia.Avaliar(a.Evidencias).Confianca }
                : a.Confianca != null ? a
                : a with { Confianca = AchadoClassificador.Classificar(a.Etapa, a.Chave, a.Titulo).Confianca })
            .ToList();

    private static async Task<(List<AchadoEtapa> Achados, string Resumo)> LerResultadoAsync(
        IServiceProvider aSp, IVarreduraRepository aRepo, string aTipo, int aRunId,
        PoliticaVarredura aPolitica, IReadOnlyDictionary<string, string> aMapaSeveridade)
    {
        var runRepo = aSp.GetRequiredService<IRunRepository>();
        switch (aTipo)
        {
            case "Recon":
            {
                var r = await aSp.GetRequiredService<IReconRepository>().BuscarAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], r?.ResumoNarrativa ?? "O recon falhou.");
                return (Normalizador.DeRecon(r), r.ResumoNarrativa ?? $"{r.TotalItens} item(ns).");
            }
            case "Arquivos":
            {
                var r = await aSp.GetRequiredService<IArquivosRepository>().BuscarAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], r?.ResumoNarrativa ?? "A varredura de arquivos falhou.");
                return (Normalizador.DeArquivos(r),
                    $"{r.Criticos} crítico(s), {r.Altos} alto(s), {r.Medios} médio(s) em {r.TotalVerificados} verificados.");
            }
            case "Checkagem":
            {
                var r = await runRepo.BuscarCheckagemAsync(aRunId);
                if (r == null || r.Status != "Concluido")
                    return ([], r is { Status: "Incompleto" }
                        ? "Incompleto: " + r.Resultados.FirstOrDefault(x => x.Status == "Incompleto")?.Detalhe
                        : r?.Observacoes ?? "A checagem terminou com erro.");
                return (Normalizador.DeCheckagem(r, aMapaSeveridade, aPolitica),
                    $"Score {r.ScoreSeguranca?.ToString() ?? "—"} · {r.Resultados.Count(x => x.Status == "Falhou")} controle(s) falharam, {r.Resultados.Count(x => x.Status == "Aviso")} aviso(s).");
            }
            case "Validacao":
            {
                var r = await runRepo.BuscarValidacaoAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], r?.ResumoNarrativa ?? "A validação terminou com erro.");
                return (Normalizador.DeValidacao(r),
                    $"Leu sem login: {r.ConseguiuLer} · gravou sem login: {r.ConseguiuGravar} · exposições: {r.Exposicoes}" +
                    (r.Resultados.Any(x => x.TipoProva == "FuzzingResumo")
                        ? $" · fuzzing: {r.Resultados.Count(x => x.TipoProva == "Fuzzing" && x.Conseguiu)} falha(s)."
                        : "."));
            }
            case "SqliLab":
            {
                var r = await runRepo.BuscarSqliLabAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], r?.ResumoNarrativa ?? "O SQLi Lab terminou com erro.");
                if (r.Vulneraveis == 0 && r.Seguros == 0 && r.Erros > 0)
                    return ([new AchadoEtapa("SqliLab", "NAO_TESTOU", "SQLi Lab não testou nada: nenhuma tentativa chegou à aplicação (404). Confira a URL do alvo e as rotas.", "Medium")],
                        $"Nenhuma das {r.TotalTentativas ?? 0} tentativas chegou à aplicação (404 ou sem resposta).");
                return (Normalizador.DeSqliLab(r), $"{r.Vulneraveis} brecha(s) em {r.TotalTentativas ?? 0} tentativas (modo SELECT)" +
                    (r.Erros > 0 ? $", {r.Erros} não chegaram à aplicação." : "."));
            }
            case "Dast":
            {
                var r = await runRepo.BuscarDastAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], "O DAST não concluiu (o ZAP está instalado e no ar?). Veja o módulo DAST.");
                return (Normalizador.DeDast(r),
                    $"Alertas: {r.AlertasCritical ?? 0} critical, {r.AlertasHigh ?? 0} high, {r.AlertasMedium ?? 0} medium.");
            }
            case "Exploracao":
            {
                var r = await aSp.GetRequiredService<IExploracaoRepository>().BuscarAsync(aRunId);
                if (r == null || r.Status != "Concluido") return ([], r?.ResumoNarrativa ?? "A exploração falhou.");
                return (Normalizador.DeExploracao(r), r.ResumoNarrativa ?? $"{r.Sucesso} cadeia(s) fechada(s).");
            }
            case "Carga":
            {
                var r = await runRepo.BuscarCargaAsync(aRunId);
                if (r == null || r.Status is not ("Concluido" or "Abortado")) return ([], r?.MotivoAbort ?? "O teste de carga terminou com erro.");
                return (Normalizador.DeCarga(r, aPolitica),
                    $"Perfil Fumaça · erro {r.TaxaErro ?? 0:0.##}% · p95 {r.LatenciaP95Ms?.ToString() ?? "—"} ms · {r.RpsMedio ?? 0:0.#} req/s"
                    + (r.Abortado ? $" · ABORTADO: {r.MotivoAbort}" : "."));
            }
            default:
                return ([], "Etapa desconhecida.");
        }
    }

    // ============================================================
    // APOIO
    // ============================================================

    private static int Pct(int aIndice, int aProgressoEtapa, int aTotal) =>
        Math.Min(99, (int)((aIndice + aProgressoEtapa / 100.0) / Math.Max(aTotal, 1) * 100));

    private static string Cortar(string aTexto, int aMax) => aTexto.Length <= aMax ? aTexto : aTexto[..aMax] + "…";

    private static string MontarNarrativa(RunVarredura aRun, ResultadoVeredito aResultado)
    {
        var versao = string.IsNullOrWhiteSpace(aRun.Versao) ? "esta versão" : $"a versão {aRun.Versao}";
        var linhas = new List<string>
        {
            aResultado.Veredito switch
            {
                "Reprovado" => $"🔴 Reprovado: {versao} NÃO deve ir para produção. {aResultado.Bloqueios} bloqueio(s), {aResultado.Ressalvas} ressalva(s).",
                "Ressalvas" => $"🟡 Aprovado com ressalvas: {versao} pode ir, mas há {aResultado.Ressalvas} ponto(s) para corrigir.",
                _ => $"🟢 Aprovado: {versao} passou em todas as etapas.",
            },
        };
        var novos = aResultado.Motivos.Count(m => m.Novo && m.Nivel != "Aceito");
        if (novos > 0) linhas.Add($"{novos} problema(s) novo(s) desde a última versão aprovada.");
        if (aResultado.Aceitos > 0) linhas.Add($"{aResultado.Aceitos} achado(s) aceito(s) por exceção de risco.");
        linhas.AddRange(aResultado.Motivos.Where(m => m.Nivel == "Bloqueia").Take(5).Select(m => $"• [{m.Etapa}] {m.Titulo}"));
        return string.Join("\n", linhas);
    }
}
