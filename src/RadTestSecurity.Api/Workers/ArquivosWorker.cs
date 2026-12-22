using System.IO.Compression;
using RadTestSecurity.Api.Arquivos;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// Varredura de arquivos sensíveis em duas frentes:
/// - Site: tenta baixar .env, .git, backups, configs... e lê o JavaScript publicado atrás de segredos.
/// - Código: pasta do repositório ou .zip da publicação, por nome de arquivo e por conteúdo.
/// Só faz GET e leitura. Nenhum segredo é gravado: as evidências saem mascaradas.
/// </summary>
public class ArquivosWorker(
    IServiceScopeFactory aScopeFactory,
    IConfiguration aConfig,
    ILogger<ArquivosWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    private static readonly HttpClient _httpOsv = CriarHttpOsv();

    private static HttpClient CriarHttpOsv()
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Dependencias/1.0");
        return http;
    }

    private const int MaxAchados = 500;
    private const long MaxBytesLidosCodigo = 500L * 1024 * 1024;

    protected override TipoJob Tipo => TipoJob.Arquivos;
    protected override int Concorrencia => 2;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IArquivosRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();
        var caminhoZip = ArquivosService.CaminhoZip(aRunId);

        RunArquivos? run = null;
        var achados = new List<AchadoArquivo>();
        var verificados = 0;
        try
        {
            run = await repo.BuscarAsync(aRunId);
            if (run == null) return;
            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId);
            if (alvo == null) return;

            await repo.AtualizarProgressoAsync(aRunId, 5, "Rodando");

            if (run.VarrerSite)
            {
                if (Fidelidade.Ligado(aConfig, Fidelidade.Arquivos))
                {
                    // Bloco A: sonda de baseline por run + regra "só Real e com assinatura" (flag Fidelidade:Arquivos).
                    // Bloco E: orçamento de requisições do módulo e semente do run (o próprio RunId).
                    var baseline = scope.ServiceProvider.GetRequiredService<BaselineResposta>();
                    var repoBaseline = scope.ServiceProvider.GetRequiredService<IRunBaselineRepository>();
                    verificados += await VarrerSiteAsync(alvo.BaseRotas, achados, aCt, baseline, alvo.Id, new SeedRun(aRunId),
                        (caminho, r) => repoBaseline.RegistrarAsync(aRunId, caminho, r.Status,
                            NormalizadorCorpo.Hash(r.Texto), r.Texto.Length, r.ContentType),
                        new OrcamentoRun(aConfig));
                }
                else
                {
                    verificados += await VarrerSiteAsync(alvo.BaseRotas, achados, aCt);
                }
            }
            await repo.AtualizarProgressoAsync(aRunId, run.VarrerCodigo ? 50 : 90, "Rodando");

            if (run.VarrerCodigo)
            {
                async Task Progresso(int p) => await repo.AtualizarProgressoAsync(aRunId, p, "Rodando");

                if (run.OrigemCodigo == "Pasta")
                {
                    if (string.IsNullOrWhiteSpace(run.CaminhoCodigo) || !Directory.Exists(run.CaminhoCodigo))
                        throw new InvalidOperationException($"A pasta '{run.CaminhoCodigo}' não existe ou não está acessível para a API.");
                    verificados += await VarrerPastaAsync(run.CaminhoCodigo, achados, Progresso, aCt);
                }
                else if (run.OrigemCodigo == "Zip")
                {
                    if (!File.Exists(caminhoZip))
                        throw new InvalidOperationException("O .zip enviado não está mais no servidor (a API pode ter reiniciado). Envie de novo.");
                    using (var zip = ZipFile.OpenRead(caminhoZip))
                        verificados += await AnalisarFontesAsync(FontesCodigo.DoZip(zip).ToList(), ContextoCodigo.Pacote, achados, Progresso, aCt);
                }

                if (aConfig.GetValue("Sast:Semgrep:Habilitado", false))
                {
                    await repo.AtualizarProgressoAsync(aRunId, 96, "Rodando");
                    await RodarSemgrepAsync(run, caminhoZip, achados, aCt);
                }
            }

            aCt.ThrowIfCancellationRequested();
            var finais = Consolidar(achados);
            await repo.SalvarAchadosAsync(aRunId, finais);

            run.Status = "Concluido";
            run.TotalVerificados = verificados;
            run.Criticos = finais.Count(a => a.Severidade == "Critical");
            run.Altos = finais.Count(a => a.Severidade == "High");
            run.Medios = finais.Count(a => a.Severidade == "Medium");
            run.Baixos = finais.Count(a => a.Severidade == "Low");
            run.ResumoNarrativa = MontarNarrativa(run, finais);
            await repo.ConcluirAsync(run);

            aLogger.LogInformation(
                "Arquivos {Id} alvo {Alvo}: verificados={Ver} critical={C} high={H} medium={M} low={L}",
                aRunId, alvo.Nome, verificados, run.Criticos, run.Altos, run.Medios, run.Baixos);
        }
        catch (OrcamentoEsgotadoException ex) when (run != null)
        {
            // Bloco E.3: orçamento estourado encerra como Incompleto (com o que já achou), nunca Concluido.
            aLogger.LogWarning("Arquivos {Id}: {Motivo}", aRunId, ex.Message);
            var parciais = Consolidar(achados);
            await repo.SalvarAchadosAsync(aRunId, parciais);
            run.Status = "Incompleto";
            run.TotalVerificados = verificados;
            run.Criticos = parciais.Count(a => a.Severidade == "Critical");
            run.Altos = parciais.Count(a => a.Severidade == "High");
            run.Medios = parciais.Count(a => a.Severidade == "Medium");
            run.Baixos = parciais.Count(a => a.Severidade == "Low");
            run.ResumoNarrativa = $"Incompleto: {ex.Message}";
            await repo.ConcluirAsync(run);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            aLogger.LogError(ex, "Erro no ArquivosWorker RunId={RunId}", aRunId);
            if (run != null)
            {
                run.Status = "Erro";
                run.ResumoNarrativa = ex is InvalidOperationException
                    ? ex.Message
                    : "Erro inesperado na varredura. Veja o log da API.";
                await repo.ConcluirAsync(run);
            }
        }
        finally
        {
            try { if (File.Exists(caminhoZip)) File.Delete(caminhoZip); }
            catch (Exception ex) { aLogger.LogWarning(ex, "Não consegui apagar o .zip temporário {Zip}", caminhoZip); }
        }
    }

    // ============================================================
    // FRENTE A — SITE
    // ============================================================

    private const string PorQueBundle =
        "Todo o JavaScript do site é baixado pelo navegador de qualquer visitante (F12 → Sources). Segredo ali dentro é público.";
    private const string CorrigirBundle =
        "Troque a chave/senha (considere vazada). Tire o segredo do front: o front chama um endpoint do backend, e só o backend usa a chave. " +
        "Lembre: toda variável VITE_ / REACT_APP_ vai parar no JavaScript publicado.";

    /// <summary>Bloco A: tipo de assinatura esperado para a sonda ("" = desconhecido, Confere devolve true).</summary>
    internal static string TipoAssinatura(Sonda aSonda) => aSonda.Codigo switch
    {
        "SITE-ENV" => "env",
        "SITE-GIT" when aSonda.Caminho.EndsWith("/HEAD", StringComparison.Ordinal) => "githead",
        "SITE-BACKUP" => "zip",
        "SITE-DUMP" => "sql",
        _ => "",
    };

    /// <param name="aBaseline">
    /// Bloco A (só com Fidelidade:Arquivos): quando informado, sonda um caminho inexistente,
    /// registra o baseline do alvo e só emite achado com Classificacao == Real e assinatura conferida.
    /// Nulo = comportamento anterior.
    /// </param>
    internal static async Task<int> VarrerSiteAsync(string aUrlBase, List<AchadoArquivo> aAchados, CancellationToken aCt,
        BaselineResposta? aBaseline = null, int aAlvoId = 0, SeedRun? aSeed = null,
        Func<string, RespostaSonda, Task>? aAoRegistrarBaseline = null, OrcamentoRun? aOrcamento = null)
    {
        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
            AllowAutoRedirect = false, // redirecionar para o login = não exposto
        };
        ProxySaida.AplicarEm(handler);
        // Bloco E: com orçamento, cada requisição consome do saldo do módulo (estouro sobe como OrcamentoEsgotadoException).
        HttpMessageHandler pipeline = aOrcamento != null ? new OrcamentoHandler(aOrcamento, Fidelidade.Arquivos, handler) : handler;
        using var http = new HttpClient(pipeline) { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgentSite);
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", MarcaSite);

        var raiz = aUrlBase.TrimEnd('/') + "/";
        // Bloco E: com semente, os caminhos sondados saem do SeedRun (dois runs com a mesma semente sondam igual).
        var marca = aSeed != null
            ? aSeed.Proximo(0, int.MaxValue).ToString("x8") + aSeed.Proximo(0, 0x10000).ToString("x4")
            : Guid.NewGuid().ToString("N")[..12];

        // Como o site responde a um caminho que não existe? (React devolve index.html com 200)
        var urlNormal = $"{raiz}rts-{marca}.txt";
        var urlPonto = $"{raiz}.rts-{marca}";
        var urlPasta = $"{raiz}rts-{marca}/";
        var baseNormal = await BaixarAsync(http, urlNormal, 256 * 1024, aCt);
        var basePonto = await BaixarAsync(http, urlPonto, 256 * 1024, aCt);
        var basePasta = await BaixarAsync(http, urlPasta, 256 * 1024, aCt);

        // Fidelidade D.3: com o baseline do run (flag Fidelidade:Arquivos), cada sonda leva três evidências.
        var d3 = aBaseline != null;
        var naoAplicavel = new List<string>();
        ControleArquivo? controle = null;
        var statusFallback = 0;
        string? tipoFallback = null;

        if (aBaseline != null)
        {
            var caminhoSonda = aBaseline.CaminhoSonda(aSeed?.Valor ?? 0);
            var respSonda = await BaixarAsync(http, raiz + caminhoSonda.TrimStart('/'), 256 * 1024, aCt);
            if (respSonda != null)
            {
                aBaseline.Registrar(aAlvoId, respSonda.Status, respSonda.Texto, respSonda.ContentType);
                controle = new ControleNegativoArquivos().Montar(caminhoSonda, respSonda.Status,
                    NormalizadorCorpo.Hash(respSonda.Texto), respSonda.ContentType);
                statusFallback = respSonda.Status;
                tipoFallback = respSonda.ContentType;
                if (aAoRegistrarBaseline != null) await aAoRegistrarBaseline(caminhoSonda, respSonda);
            }
        }

        var verificados = 0;
        foreach (var sonda in SondasSite.Sondas)
        {
            aCt.ThrowIfCancellationRequested();
            var url = raiz + sonda.Caminho.TrimStart('/');
            var resp = await BaixarAsync(http, url, d3 ? DecisaoArquivos.MaxBytesSonda : 256 * 1024, aCt);
            verificados++;
            if (resp == null) continue;

            var (baseline, urlBaseline) = sonda.Caminho.EndsWith('/') ? (basePasta, urlPasta)
                : sonda.Caminho.Split('/').Any(p => p.StartsWith('.')) ? (basePonto, urlPonto)
                : (baseNormal, urlNormal);

            if (d3)
            {
                var achadoD3 = await AvaliarD3Async(http, sonda, url, resp, baseline, urlBaseline,
                    aBaseline!, aAlvoId, controle, statusFallback, tipoFallback, naoAplicavel, aCt);
                if (achadoD3 != null) aAchados.Add(achadoD3);
                continue;
            }

            if (!SondasSite.EstaExposto(sonda, resp, baseline)) continue;

            // Bloco A: achado só sai quando a resposta é Real e a assinatura do tipo confere.
            if (aBaseline != null
                && (aBaseline.Classificar(aAlvoId, resp.Status, resp.Texto, resp.ContentType) != ClassificacaoResposta.Real
                    || !AssinaturaConteudo.Confere(TipoAssinatura(sonda), resp.Corpo, resp.Texto)))
                continue;

            List<AchadoArquivo> segredos = resp.PareceHtml ? [] : RegrasConteudo.Analisar(sonda.Caminho.TrimStart('/'), resp.Texto, "Site", url);
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Site",
                RegraCodigo = sonda.Codigo,
                Titulo = sonda.Titulo,
                Local = url,
                Severidade = segredos.Any(s => s.Severidade is "Critical" or "High") ? "Critical" : sonda.Severidade,
                Evidencia = SondasSite.Evidencia(sonda, resp, segredos),
                PorQue = sonda.PorQue,
                ComoCorrigir = sonda.ComoCorrigir,
            });
        }

        if (naoAplicavel.Count > 0)
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Site",
                RegraCodigo = DecisaoArquivos.RegraNaoAplicavel,
                Titulo = $"NaoAplicavel: {naoAplicavel.Count} sonda(s) responderam o fallback do site (soft-404), sem achado",
                Local = raiz,
                Severidade = "Info",
                Evidencia = Mascara.Truncar(string.Join(", ", naoAplicavel), 1000),
                PorQue = "O site devolve a mesma página para qualquer caminho: um 200 nesses caminhos não prova que o arquivo existe.",
                ComoCorrigir = "Nada a corrigir: registro de que a sonda não se aplica a este alvo.",
            });

        // JavaScript publicado: segredos e source maps
        var home = await BaixarAsync(http, raiz, 512 * 1024, aCt);
        if (home is { Ok: true, PareceHtml: true })
        {
            var mapas = new List<string>();
            foreach (var script in SondasSite.ScriptsDaPagina(new Uri(raiz), home.Texto))
            {
                aCt.ThrowIfCancellationRequested();
                var js = await BaixarAsync(http, script.AbsoluteUri, 5 * 1024 * 1024, aCt);
                verificados++;
                if (js is not { Ok: true } || js.PareceHtml) continue;

                foreach (var achado in RegrasConteudo.Analisar(script.AbsolutePath.TrimStart('/'), js.Texto, "Site",
                             script.AbsoluteUri, RegrasConteudo.RegrasBundleJs))
                {
                    achado.Titulo += " no JavaScript publicado";
                    achado.PorQue = PorQueBundle;
                    achado.ComoCorrigir = CorrigirBundle;
                    aAchados.Add(achado);
                }

                var mapa = SondasSite.SourceMapDoScript(script, js.Texto);
                if (mapa == null) continue;
                var respMapa = await BaixarAsync(http, mapa.AbsoluteUri, 64 * 1024, aCt);
                if (respMapa is { Ok: true } && respMapa.Texto.Contains("\"sources\""))
                    mapas.Add(mapa.AbsoluteUri);
            }

            if (mapas.Count > 0)
            {
                aAchados.Add(new AchadoArquivo
                {
                    Frente = "Site",
                    RegraCodigo = "SITE-SOURCEMAP",
                    Titulo = $"Source map publicado ({mapas.Count} arquivo(s))",
                    Local = mapas[0],
                    Severidade = "Medium",
                    Evidencia = Mascara.Truncar(string.Join(" | ", mapas), 1000),
                    PorQue = "Com o .map, qualquer visitante reconstrói o código-fonte original do front (nomes, comentários, regras de negócio).",
                    ComoCorrigir = "No vite.config.ts use build: { sourcemap: false } ou não publique os arquivos .map.",
                });
            }
        }

        return verificados;
    }

    private const string UserAgentSite = "RadTestSecurity-ArquivosSensiveis/1.0";
    private const string MarcaSite = "varredura-arquivos";

    /// <summary>
    /// Fidelidade D.3: decide a sonda pelas regras de DecisaoArquivos e, quando vira achado,
    /// leva as três evidências (Baseline, Controle, Prova). Devolve nulo quando não há achado.
    /// </summary>
    private static async Task<AchadoArquivo?> AvaliarD3Async(HttpClient aHttp, Sonda aSonda, string aUrl,
        RespostaSonda aResp, RespostaSonda? aBaselineMarca, string aUrlBaselineMarca,
        BaselineResposta aBaseline, int aAlvoId, ControleArquivo? aControle, int aStatusFallback, string? aTipoFallback,
        List<string> aNaoAplicavel, CancellationToken aCt)
    {
        if (!aResp.Ok) return null;

        var classe = aBaseline.Classificar(aAlvoId, aResp.Status, aResp.Texto, aResp.ContentType);
        var tipo = TipoAssinatura(aSonda);

        // Sonda sem assinatura conhecida: a validação de conteúdo da própria sonda continua sendo a porta.
        if (classe != ClassificacaoResposta.Soft404 && tipo.Length == 0 && !SondasSite.EstaExposto(aSonda, aResp, aBaselineMarca))
            return null;

        var decisao = DecisaoArquivos.Decidir(classe, tipo, aResp.Corpo, aResp.Texto, aResp.ContentType, aStatusFallback, aTipoFallback);
        if (decisao.Destino == DecisaoArquivos.Destino.NaoAplicavel)
        {
            aNaoAplicavel.Add(aSonda.Caminho);
            return null;
        }

        var confianca = RegraEvidencia.Suspeita;
        var motivo = decisao.Motivo;
        if (decisao.Destino == DecisaoArquivos.Destino.Confirmar)
        {
            var confirmacao = await ConfirmadorAchado.ConfirmarAsync(async ct =>
            {
                var r = await BaixarAsync(aHttp, aUrl, DecisaoArquivos.MaxBytesSonda, ct);
                return (r?.Status ?? 0, r?.Texto ?? "");
            }, aCt);
            (confianca, motivo) = confirmacao.Confirmado
                ? (RegraEvidencia.Confirmado, (string?)null)
                : (RegraEvidencia.Suspeita, DecisaoArquivos.MotivoNaoReproduziu);
        }

        var evidencias = DecisaoArquivos.Evidencias(
            DecisaoArquivos.EvidenciaBaseline(aUrlBaselineMarca, aBaselineMarca),
            aControle != null ? DecisaoArquivos.EvidenciaControle(aControle) : "",
            DecisaoArquivos.EvidenciaProva(aUrl, [$"User-Agent: {UserAgentSite}", $"X-RadTestSecurity: {MarcaSite}"], aResp));

        List<AchadoArquivo> segredos = aResp.PareceHtml ? [] : RegrasConteudo.Analisar(aSonda.Caminho.TrimStart('/'), aResp.Texto, "Site", aUrl);
        return new AchadoArquivo
        {
            Frente = "Site",
            RegraCodigo = aSonda.Codigo,
            Titulo = motivo == null ? aSonda.Titulo : $"{aSonda.Titulo} (suspeita: {motivo})",
            Local = aUrl,
            Severidade = segredos.Any(s => s.Severidade is "Critical" or "High") ? "Critical" : aSonda.Severidade,
            Evidencia = SondasSite.Evidencia(aSonda, aResp, segredos),
            PorQue = aSonda.PorQue,
            ComoCorrigir = aSonda.ComoCorrigir,
            Confianca = confianca,
            MotivoConfianca = motivo,
            EvidenciaBaseline = DecisaoArquivos.Conteudo(evidencias, PapelEvidencia.Baseline),
            EvidenciaControle = DecisaoArquivos.Conteudo(evidencias, PapelEvidencia.Controle),
            EvidenciaProva = DecisaoArquivos.Conteudo(evidencias, PapelEvidencia.Prova),
        };
    }

    private static async Task<RespostaSonda?> BaixarAsync(HttpClient aHttp, string aUrl, int aMaxBytes, CancellationToken aCt)
    {
        try
        {
            using var resp = await aHttp.GetAsync(aUrl, HttpCompletionOption.ResponseHeadersRead, aCt);
            await using var stream = await resp.Content.ReadAsStreamAsync(aCt);
            // Lê até o teto sem reservar o teto inteiro (o D.3 sobe o teto das sondas para 4 MB).
            using var corpo = new MemoryStream();
            var buffer = new byte[81920];
            int n;
            while (corpo.Length < aMaxBytes
                   && (n = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, aMaxBytes - corpo.Length)), aCt)) > 0)
                corpo.Write(buffer, 0, n);
            return new RespostaSonda((int)resp.StatusCode, resp.Content.Headers.ContentType?.MediaType, corpo.ToArray());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            return null;
        }
    }

    // ============================================================
    // FRENTE B — CÓDIGO
    // ============================================================

    private async Task<int> VarrerPastaAsync(string aPasta, List<AchadoArquivo> aAchados, Func<int, Task> aProgresso, CancellationToken aCt)
    {
        var (ehRepo, _) = await GitLeitura.RodarAsync(aPasta, aCt, "rev-parse", "--is-inside-work-tree");
        if (!ehRepo)
        {
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = "GIT-SEMREPO",
                Titulo = "Pasta varrida sem git: .gitignore e histórico não foram conferidos",
                Local = aPasta,
                Severidade = "Info",
                PorQue = "Sem o git (ou sem permissão no repositório), a varredura olha todos os arquivos da pasta, inclusive os que estariam no .gitignore.",
                ComoCorrigir = "Aponte para a raiz do clone do repositório e confirme que o git está instalado no servidor da API.",
            });
            return await AnalisarFontesAsync(FontesCodigo.DaPasta(aPasta).ToList(), ContextoCodigo.Repositorio, aAchados, aProgresso, aCt);
        }

        // O que seria commitado: rastreados + novos não ignorados
        var (okLista, lista) = await GitLeitura.RodarAsync(aPasta, aCt,
            "ls-files", "-z", "--cached", "--others", "--exclude-standard");
        aCt.ThrowIfCancellationRequested(); // git interrompido devolve vazio: não é "pasta sem git"
        var caminhos = okLista
            ? lista.Split('\0', StringSplitOptions.RemoveEmptyEntries).ToList()
            : [];
        var fontes = okLista ? FontesCodigo.DaListaGit(aPasta, caminhos).ToList() : FontesCodigo.DaPasta(aPasta).ToList();

        await ConferirGitignoreAsync(aPasta, caminhos, aAchados, aCt);
        await ConferirHistoricoAsync(aPasta, caminhos, aAchados, aCt);

        return await AnalisarFontesAsync(fontes, ContextoCodigo.Repositorio, aAchados, aProgresso, aCt);
    }

    private static async Task ConferirGitignoreAsync(string aPasta, List<string> aCaminhos, List<AchadoArquivo> aAchados, CancellationToken aCt)
    {
        async Task<bool> Ignorado(string aCaminho) =>
            (await GitLeitura.RodarAsync(aPasta, aCt, "check-ignore", "-q", "--no-index", aCaminho)).Ok;

        void Falta(string aPadrao, string aSeveridade, string aPorQue) => aAchados.Add(new AchadoArquivo
        {
            Frente = "Codigo",
            RegraCodigo = "GIT-IGNORE",
            Titulo = $".gitignore não cobre '{aPadrao}'",
            Local = ".gitignore",
            Severidade = aSeveridade,
            PorQue = aPorQue,
            ComoCorrigir = $"Adicione a linha '{aPadrao}' no .gitignore da raiz do repositório e faça commit.",
        });

        if (!await Ignorado(".env") || !await Ignorado("config/.env.local"))
            Falta(".env*", "High", "Sem essa linha, o primeiro 'git add .' de alguém leva o .env (com as senhas) para o repositório.");

        if (aCaminhos.Any(c => RegrasConteudo.Nome(c) == "package.json") && !await Ignorado("node_modules/x/index.js"))
            Falta("node_modules/", "Medium", "Sem essa linha, milhares de arquivos de bibliotecas vão para o git e escondem o que realmente mudou.");

        var csproj = aCaminhos.FirstOrDefault(c => c.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase));
        if (csproj != null)
        {
            var dir = csproj.Contains('/') ? csproj[..csproj.LastIndexOf('/')] + "/" : "";
            if (!await Ignorado($"{dir}bin/Debug/app.dll") || !await Ignorado($"{dir}obj/project.assets.json"))
                Falta("bin/ e obj/", "Low", "Pastas de build vão para o git e às vezes levam junto appsettings com senha copiados para a saída.");

            if (!await Ignorado($"{dir}appsettings.Database.json"))
                Falta("appsettings.Database.json", "Medium", "Pela convenção da RADINFO a conexão local fica nesse arquivo, que nunca deve ir para o git.");
        }
    }

    private static async Task ConferirHistoricoAsync(string aPasta, List<string> aAtuais, List<AchadoArquivo> aAchados, CancellationToken aCt)
    {
        var (ok, saida) = await GitLeitura.RodarAsync(aPasta, aCt,
            "log", "--all", "--diff-filter=A", "--name-only", "--format=", "--relative", "--", ".");
        if (!ok) return;

        var atuais = aAtuais.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var noHistorico = saida.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(c => RegrasNome.EhGraveNoHistorico(c) && !atuais.Contains(c))
            .Take(20);

        foreach (var caminho in noHistorico)
        {
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = "GIT-HISTORICO",
                Titulo = "Arquivo sensível já esteve no histórico do git",
                Local = caminho,
                Severidade = "High",
                PorQue = "Apagar o arquivo num commit novo não tira ele do histórico: qualquer um com o repositório volta no tempo e lê as senhas.",
                ComoCorrigir = "Troque TODAS as senhas/chaves que estavam nesse arquivo. Se quiser limpar o histórico, combine com a equipe e use 'git filter-repo' (reescreve o histórico de todo mundo).",
            });
        }
    }

    private async Task<int> AnalisarFontesAsync(
        List<ArquivoFonte> aFontes, ContextoCodigo aContexto, List<AchadoArquivo> aAchados,
        Func<int, Task> aProgresso, CancellationToken aCt)
    {
        long bytesLidos = 0;
        var pacotes = new List<PacoteDeclarado>();
        var sast = new AnalisadorCodigo();
        for (var i = 0; i < aFontes.Count; i++)
        {
            aCt.ThrowIfCancellationRequested();
            var fonte = aFontes[i];

            aAchados.AddRange(RegrasNome.Avaliar(fonte.Caminho, aContexto));

            var ehManifesto = Dependencias.EhManifesto(fonte.Caminho);
            if (bytesLidos < MaxBytesLidosCodigo || ehManifesto)
            {
                var texto = FontesCodigo.LerTexto(fonte);
                if (texto != null)
                {
                    bytesLidos += texto.Length;
                    aAchados.AddRange(RegrasConteudo.Analisar(fonte.Caminho, texto, "Codigo"));
                    if (ehManifesto) pacotes.AddRange(Dependencias.LerManifesto(fonte.Caminho, texto));
                    sast.Analisar(fonte.Caminho, texto);
                }
            }

            if (i % 250 == 0)
                await aProgresso(50 + (int)(45.0 * i / Math.Max(aFontes.Count, 1)));
        }

        aAchados.AddRange(sast.Resultado());

        aAchados.AddRange(Dependencias.PackageJsonSemLock(aFontes.Select(f => f.Caminho).ToList()));
        if (pacotes.Count > 0)
            await AnalisarDependenciasAsync(pacotes, aAchados, aCt);
        return aFontes.Count;
    }

    /// SAST extra com Semgrep (opcional). Pasta: roda direto nela. Zip: extrai numa pasta temporária e apaga no fim.
    private async Task RodarSemgrepAsync(RunArquivos aRun, string aCaminhoZip, List<AchadoArquivo> aAchados, CancellationToken aCt)
    {
        var exe = aConfig["Sast:Semgrep:Executavel"] ?? "semgrep";
        var configs = aConfig.GetSection("Sast:Semgrep:Configs").Get<string[]>() is { Length: > 0 } c ? c : Semgrep.ConfigsPadrao;
        var timeout = TimeSpan.FromMinutes(aConfig.GetValue("Sast:Semgrep:TimeoutMinutos", 15));

        string? temp = null;
        try
        {
            var pasta = aRun.CaminhoCodigo;
            if (aRun.OrigemCodigo == "Zip")
            {
                if (!File.Exists(aCaminhoZip)) return;
                temp = Path.Combine(Path.GetTempPath(), "rts-semgrep-" + Guid.NewGuid().ToString("N")[..12]);
                ZipFile.ExtractToDirectory(aCaminhoZip, temp); // .NET recusa entradas que saem da pasta (zip-slip)
                pasta = temp;
            }
            if (string.IsNullOrWhiteSpace(pasta)) return;

            var (achados, erro) = await Semgrep.RodarAsync(exe, pasta, configs, timeout, aCt);
            aAchados.AddRange(achados);
            if (erro != null)
            {
                aLogger.LogWarning("Semgrep: {Erro}", erro);
                aAchados.Add(new AchadoArquivo
                {
                    Frente = "Codigo",
                    RegraCodigo = "SG-FALHOU",
                    Titulo = "Semgrep não rodou: só as regras internas analisaram o código",
                    Local = exe,
                    Severidade = "Info",
                    Evidencia = Mascara.Truncar(erro, 500),
                    PorQue = "O Semgrep acrescenta milhares de regras da comunidade à análise interna.",
                    ComoCorrigir = "Instale com 'pip install semgrep' na máquina da API ou desligue Sast:Semgrep:Habilitado.",
                });
            }
            else
            {
                aLogger.LogInformation("Semgrep: {Qtd} achado(s).", achados.Count);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            aLogger.LogWarning(ex, "Semgrep: falha ao preparar a pasta");
        }
        finally
        {
            if (temp != null)
                try { Directory.Delete(temp, recursive: true); } catch { /* melhor esforço */ }
        }
    }

    /// SCA: consulta a OSV.dev com nome e versão dos pacotes (nenhum código sai da máquina).
    private async Task AnalisarDependenciasAsync(List<PacoteDeclarado> aPacotes, List<AchadoArquivo> aAchados, CancellationToken aCt)
    {
        var qtd = aPacotes.Select(p => (p.Ecossistema, p.Nome.ToLowerInvariant(), p.Versao)).Distinct().Count();
        if (!aConfig.GetValue("Dependencias:ConsultarOsv", true))
        {
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = "DEP-DESLIGADO",
                Titulo = $"Análise de dependências desligada ({qtd} pacote(s) não verificados)",
                Local = "appsettings.json → Dependencias:ConsultarOsv",
                Severidade = "Info",
                PorQue = "Sem a consulta, bibliotecas com vulnerabilidade conhecida passam despercebidas.",
                ComoCorrigir = "Ligue Dependencias:ConsultarOsv (precisa de acesso a https://api.osv.dev).",
            });
            return;
        }

        try
        {
            var url = aConfig["Dependencias:OsvUrl"] ?? "https://api.osv.dev";
            var achados = await Dependencias.ConsultarAsync(_httpOsv, url, aPacotes, aCt);
            aAchados.AddRange(achados);
            aLogger.LogInformation("Dependências: {Qtd} pacote(s) verificados na OSV, {Vuln} vulnerabilidade(s).", qtd, achados.Count);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException && !aCt.IsCancellationRequested)
        {
            aLogger.LogWarning(ex, "Falha ao consultar a OSV.dev");
            aAchados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = "DEP-OSV-FALHOU",
                Titulo = $"Dependências não verificadas: OSV.dev fora do alcance ({qtd} pacote(s))",
                Local = aConfig["Dependencias:OsvUrl"] ?? "https://api.osv.dev",
                Severidade = "Medium",
                Evidencia = Mascara.Truncar(ex.GetBaseException().Message, 300),
                PorQue = "A verificação de bibliotecas vulneráveis não rodou; a versão pode ter dependências com falhas públicas.",
                ComoCorrigir = "Libere o acesso HTTPS da API a api.osv.dev (ou configure um espelho em Dependencias:OsvUrl) e rode de novo.",
            });
        }
    }

    // ============================================================
    // RESULTADO
    // ============================================================

    private static readonly Dictionary<string, int> _ordem = new()
    { ["Critical"] = 0, ["High"] = 1, ["Medium"] = 2, ["Low"] = 3, ["Info"] = 4 };

    public static List<AchadoArquivo> Consolidar(List<AchadoArquivo> aAchados) =>
        aAchados
            .GroupBy(a => (a.RegraCodigo, a.Local))
            .Select(g => g.First())
            .OrderBy(a => _ordem.GetValueOrDefault(a.Severidade, 5))
            .Take(MaxAchados)
            .ToList();

    public static string Veredito(int aCriticos, int aAltos, int aMedios) =>
        aCriticos + aAltos > 0 ? "Reprovado" : aMedios > 0 ? "Ressalvas" : "Aprovado";

    private static string MontarNarrativa(RunArquivos aRun, List<AchadoArquivo> aAchados)
    {
        var veredito = Veredito(aRun.Criticos, aRun.Altos, aRun.Medios);
        var linhas = new List<string>
        {
            veredito switch
            {
                "Reprovado" => $"🔴 Reprovado para produção: {aRun.Criticos} crítico(s) e {aRun.Altos} alto(s).",
                "Ressalvas" => $"🟡 Aprovado com ressalvas: {aRun.Medios} achado(s) médio(s) para corrigir.",
                _ => "🟢 Nenhum arquivo sensível encontrado.",
            },
            $"Verificados: {aRun.TotalVerificados} (site: {aAchados.Count(a => a.Frente == "Site")} achado(s), código: {aAchados.Count(a => a.Frente == "Codigo")} achado(s)).",
        };
        linhas.AddRange(aAchados
            .Where(a => a.Severidade is "Critical" or "High")
            .Take(5)
            .Select(a => $"• {a.Titulo} — {a.Local}"));
        return string.Join("\n", linhas);
    }
}
