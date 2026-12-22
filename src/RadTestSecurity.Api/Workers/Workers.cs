using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using NBomber.Contracts;
using NBomber.CSharp;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Workers;

// ============================================================
// WORKER: CHECKAGEM DEFENSIVA
// ============================================================

public class CheckJobWorker(
    IServiceScopeFactory aScopeFactory,
    ILogger<CheckJobWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    protected override TipoJob Tipo => TipoJob.Check;
    protected override int Concorrencia => 4;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var runRepo  = scope.ServiceProvider.GetRequiredService<IRunRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();

        try
        {
            var run = await runRepo.BuscarCheckagemAsync(aRunId);
            if (run == null) return;

            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId);
            if (alvo == null) return;

            await runRepo.AtualizarProgressoCheckagemAsync(aRunId, 0, "Rodando");

            var regras = CheckRuleRegistry.ObterTodos();
            using var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, _, _, _) => true // ignora cert inválido para testar
            };
            ProxySaida.AplicarEm(handler); // se o modo proxy residencial estiver ligado, sai pelo proxy
            using var httpClient = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            // Identifica a ferramenta no servidor do alvo: no monitor do cliente aparece como teste interno, não ataque anônimo
            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Checagem/1.0");
            httpClient.DefaultRequestHeaders.Add("X-RadTestSecurity", "checagem-controlada");

            // Bloco B (só com Fidelidade:Checks): cada controle roda por eixo (Anonimo/PerfilA/PerfilB).
            ContextoExecucao? contexto = null;
            var temCredencial = false;
            if (Fidelidade.Ligado(scope.ServiceProvider.GetService<IConfiguration>(), Fidelidade.Checks))
            {
                var gate = scope.ServiceProvider.GetRequiredService<IAgressividadeGate>();
                contexto = new ContextoExecucao(aRunId, alvo.Id,
                    NivelAgressividadeConversao.DoPerfil(gate.PerfilPadrao(alvo.Ambiente)), scope.ServiceProvider);
                temCredencial = ChecagemPorEixo.TemCredencial(alvo);
            }

            if (contexto != null)
            {
                // Bloco E: orçamento de requisições do módulo; estouro encerra o run como Incompleto.
                var fid = await ChecagemPorEixo.ExecutarTodasAsync(regras, alvo, aRunId, contexto, temCredencial,
                    new OrcamentoRun(scope.ServiceProvider.GetRequiredService<IConfiguration>()),
                    runRepo.SalvarResultadoControleEixoAsync,
                    p => runRepo.AtualizarProgressoCheckagemAsync(aRunId, p, "Rodando"), aCt);
                var totalFid = fid.Passou + fid.Falhou + fid.Aviso;
                await runRepo.ConcluirCheckagemAsync(aRunId, totalFid > 0 ? (int)(fid.Passou * 100.0 / totalFid) : 100, fid.Status);
                return;
            }

            var passou = 0; var falhou = 0; var aviso = 0;
            for (int i = 0; i < regras.Count; i++)
            {
                var regra = regras[i];

                var sw = Stopwatch.StartNew();
                ResultadoCheck resultado;

                try
                {
                    resultado = await regra.ExecutarAsync(alvo, httpClient, aCt);
                }
                catch (Exception ex) when (!aCt.IsCancellationRequested)
                {
                    resultado = new(regra.Codigo, regra.Nome, regra.Categoria,
                        StatusControle.Aviso, $"Erro ao executar: {ex.Message}");
                }
                sw.Stop();
                // Regra que engoliu o cancelamento devolveria um resultado falso: não grava.
                aCt.ThrowIfCancellationRequested();

                if (resultado.Status == StatusControle.Passou) passou++;
                else if (resultado.Status == StatusControle.Falhou) falhou++;
                else if (resultado.Status == StatusControle.Aviso) aviso++;

                await runRepo.SalvarResultadoControleAsync(new ResultadoControle
                {
                    RunCheckagemId = aRunId,
                    ControleCodigo = resultado.ControleCodigo,
                    NomeControle   = resultado.NomeControle,
                    Categoria      = resultado.Categoria,
                    Status         = resultado.Status.ToString(),
                    Detalhe        = resultado.Detalhe,
                    Evidencia      = resultado.Evidencia,
                    Recomendacao   = resultado.Recomendacao,
                    DuracaoMs      = (int)sw.ElapsedMilliseconds
                });

                var progresso = (int)((i + 1) * 100.0 / regras.Count);
                await runRepo.AtualizarProgressoCheckagemAsync(aRunId, progresso, "Rodando");
                aLogger.LogInformation("Check {RunId}: {Codigo} → {Status}", aRunId, regra.Codigo, resultado.Status);
            }

            // Score: (passou / total sem pulados) * 100.
            // Pulado = não se aplica, aceitável no ambiente (ex.: HTTP em Dev) ou verificação manual:
            // nada disso é algo que a ferramenta comprovou errado, então não desconta nota.
            var total = passou + falhou + aviso;
            var score = total > 0 ? (int)(passou * 100.0 / total) : 100;
            var statusFinal = falhou == 0 ? "Concluido" : "Concluido";
            await runRepo.ConcluirCheckagemAsync(aRunId, score, statusFinal);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            aLogger.LogError(ex, "Erro no CheckJobWorker RunId={RunId}", aRunId);
            await runRepo.AtualizarProgressoCheckagemAsync(aRunId, 0, "Erro");
        }
    }

}

// ============================================================
// ZAP ORCHESTRATOR
// ============================================================

public class ZapOrchestratorService(IConfiguration aConfig, ILogger<ZapOrchestratorService> aLogger)
{
    private readonly string _zapHost = aConfig["Dast:ZapHost"] ?? "localhost";
    private readonly int    _zapPort = int.Parse(aConfig["Dast:ZapPorta"] ?? "8090");
    private readonly int    _timeout = int.Parse(aConfig["Dast:TimeoutSegundos"] ?? "600");
    private Process? _zapProcess;

    private string ZapApi(string aPath) => $"http://{_zapHost}:{_zapPort}/JSON/{aPath}";

    public async Task<(bool Ok, string Motivo)> IniciarDaemonAsync(CancellationToken aCt)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            await client.GetAsync(ZapApi("core/view/version/"), aCt);
            aLogger.LogInformation("ZAP já rodando em porta {Port}", _zapPort);
            return (true, "");
        }
        catch when (!aCt.IsCancellationRequested) { /* não está rodando, iniciar */ }

        var zapDir = LocalizarPastaZap();
        if (zapDir == null)
        {
            var msg = "OWASP ZAP não encontrado. Instale com winget install ZAP.ZAP e rode o scan de novo.";
            aLogger.LogError("{Msg}", msg);
            return (false, msg);
        }

        var java = LocalizarJava(zapDir);
        var jar = Directory.GetFiles(zapDir, "zap-*.jar").FirstOrDefault();
        if (java == null || jar == null)
        {
            var msg = java == null
                ? "ZAP está instalado, mas o Java 17+ não está no PATH. O ZAP usa o JRE do Eclipse Adoptium — o DAST agora tenta esse caminho. Se persistir, instale um JDK 17."
                : $"Pasta do ZAP sem zap-*.jar: {zapDir}";
            aLogger.LogError("{Msg}", msg);
            return (false, msg);
        }

        try
        {
            _zapProcess = Process.Start(new ProcessStartInfo
            {
                FileName = java,
                Arguments = $"-Xmx512m -jar \"{jar}\" -daemon -port {_zapPort} -config api.disablekey=true",
                WorkingDirectory = zapDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true
            });
        }
        catch (Exception ex)
        {
            var msg = $"Não conseguiu iniciar o ZAP: {ex.Message}";
            aLogger.LogError(ex, "{Msg}", msg);
            return (false, msg);
        }

        for (int i = 0; i < 45; i++)
        {
            await Task.Delay(2000, aCt);
            try
            {
                await client.GetAsync(ZapApi("core/view/version/"), aCt);
                aLogger.LogInformation("ZAP iniciado na porta {Port}", _zapPort);
                return (true, "");
            }
            catch when (!aCt.IsCancellationRequested) { }
        }

        var timeout = "ZAP não respondeu na porta 8090 em 90s. Confira se o Java iniciou o zap-*.jar.";
        aLogger.LogError("{Msg}", timeout);
        return (false, timeout);
    }

    private static string? LocalizarPastaZap()
    {
        var candidatos = new[]
        {
            @"C:\Program Files\ZAP\Zed Attack Proxy",
            @"C:\Program Files (x86)\ZAP\Zed Attack Proxy",
            Path.Combine(AppContext.BaseDirectory, "tools", "zap")
        };
        return candidatos.FirstOrDefault(d =>
            Directory.Exists(d)
            && (File.Exists(Path.Combine(d, "zap.bat")) || Directory.GetFiles(d, "zap-*.jar").Length > 0));
    }

    private static string? LocalizarJava(string aZapDir)
    {
        var cfg = Path.Combine(aZapDir, ".install4j", "inst_jre.cfg");
        if (File.Exists(cfg))
        {
            var jreHome = File.ReadAllText(cfg).Trim().Trim('"');
            var fromCfg = Path.Combine(jreHome, "bin", "java.exe");
            if (File.Exists(fromCfg)) return fromCfg;
        }

        foreach (var pasta in new[]
                 {
                     @"C:\Program Files\Eclipse Adoptium",
                     @"C:\Program Files\Microsoft",
                     @"C:\Program Files\Java"
                 })
        {
            if (!Directory.Exists(pasta)) continue;
            var found = Directory.GetFiles(pasta, "java.exe", SearchOption.AllDirectories)
                .FirstOrDefault(p => p.Contains("bin", StringComparison.OrdinalIgnoreCase));
            if (found != null) return found;
        }

        return null;
    }

    public int TimeoutSegundos => _timeout;

    /// <summary>Lê a resposta do ZAP. Se vier erro ({"code","message"}), lança com a mensagem do próprio ZAP.</summary>
    private static async Task<JsonElement> LerAsync(HttpResponseMessage aResp, string aAcao)
    {
        var json = await aResp.Content.ReadAsStringAsync();
        JsonElement raiz;
        try { raiz = JsonDocument.Parse(json).RootElement.Clone(); }
        catch (JsonException)
        {
            throw new InvalidOperationException($"O ZAP respondeu algo inesperado ao {aAcao} (HTTP {(int)aResp.StatusCode}).");
        }
        if (raiz.ValueKind == JsonValueKind.Object
            && raiz.TryGetProperty("code", out var codigo) && raiz.TryGetProperty("message", out var mensagem))
            throw new InvalidOperationException($"O ZAP recusou {aAcao}: {mensagem.GetString()} ({codigo.GetString()}).");
        return raiz;
    }

    private async Task<JsonElement> ChamarAsync(HttpClient aClient, string aPath, string aAcao, CancellationToken aCt = default) =>
        await LerAsync(await aClient.GetAsync(ZapApi(aPath), aCt), aAcao);

    /// <summary>
    /// Regex (Java, usada pelo ZAP) que casa só com as rotas autorizadas do alvo, com ou sem querystring.
    /// Parâmetros de rota como {id} viram um segmento qualquer.
    /// </summary>
    public static string RegexRotas(string aUrlBase, IEnumerable<string> aCaminhos)
    {
        var rotas = aCaminhos
            .Select(c => "/" + c.Split('?')[0].Trim().Trim('/'))
            .Distinct()
            .Select(c => Regex.Replace(Regex.Escape(c), @"\\\{[^/}]*\}", "[^/]+"));
        return "^" + Regex.Escape(aUrlBase.TrimEnd('/')) + "(" + string.Join("|", rotas) + @")/?(\?.*)?$";
    }

    public async Task<(string Nome, string Id)> CriarContextoAsync(HttpClient aClient, string aRegex)
    {
        var nome = $"RAD_{Guid.NewGuid():N}";
        var r = await ChamarAsync(aClient, $"context/action/newContext/?contextName={nome}", "criar o contexto");
        var id = r.GetProperty("contextId").GetString()
            ?? throw new InvalidOperationException("O ZAP não devolveu o id do contexto.");
        await ChamarAsync(aClient,
            $"context/action/includeInContext/?contextName={nome}&regex={Uri.EscapeDataString(aRegex)}",
            "restringir o contexto às rotas autorizadas");
        return (nome, id);
    }

    public async Task RemoverContextoAsync(HttpClient aClient, string aNome)
    {
        try { await aClient.GetAsync(ZapApi($"context/action/removeContext/?contextName={aNome}")); }
        catch (Exception ex) { aLogger.LogDebug(ex, "Não consegui remover o contexto {Nome} do ZAP", aNome); }
    }

    /// <summary>
    /// Faz o ZAP conhecer a rota (sem isso o active scan responde url_not_found), já com o que ele precisa para injetar:
    /// querystring e corpo de exemplo (do OpenAPI; sem contrato, POST/PUT/PATCH vão com {}) e a sessão de login.
    /// DELETE não é semeado. Devolve se semeou.
    /// </summary>
    public async Task<bool> SemearRotaAsync(
        HttpClient aClient, string aUrlBase, AlvoRota aRota, Services.ExemploRequisicao? aExemplo, Services.SessaoAlvo? aSessao, CancellationToken aCt)
    {
        var metodo = aRota.Metodo.Trim().ToUpperInvariant();
        if (metodo == "") metodo = "GET";
        if (metodo is not ("GET" or "HEAD" or "POST" or "PUT" or "PATCH")) return false;

        var caminho = "/" + Regex.Replace(aRota.Caminho.Split('?')[0].Trim().TrimStart('/'), @"\{[^/}]*\}", "1");
        var url = aUrlBase.TrimEnd('/') + caminho + (aExemplo?.Query is { Length: > 0 } q ? "?" + q : "");
        var corpo = metodo is "POST" or "PUT" or "PATCH" ? aExemplo?.CorpoJson ?? "{}" : null;

        var bruto = new System.Text.StringBuilder()
            .Append($"{metodo} {url} HTTP/1.1\r\nHost: {new Uri(url).Authority}\r\nAccept: application/json\r\n");
        if (aSessao != null) bruto.Append($"{aSessao.Cabecalho}: {aSessao.Valor}\r\n");
        if (corpo != null)
            bruto.Append($"Content-Type: application/json\r\nContent-Length: {System.Text.Encoding.UTF8.GetByteCount(corpo)}\r\n");
        bruto.Append("\r\n").Append(corpo);

        await ChamarAsync(aClient, $"core/action/sendRequest/?request={Uri.EscapeDataString(bruto.ToString())}&followRedirects=false",
            $"enviar {metodo} {caminho}", aCt);
        return true;
    }

    /// <summary>
    /// Regra do Replacer que põe a sessão (Authorization/Cookie) em toda requisição do ZAP — mas só nas URLs das rotas
    /// autorizadas, para o token não ir para outros sites que passem pelo ZAP. Devolve o nome da regra (null = sem Replacer).
    /// </summary>
    public async Task<string?> AtivarSessaoAsync(HttpClient aClient, Services.SessaoAlvo aSessao, string aRegexUrls)
    {
        var nome = $"RAD_{Guid.NewGuid():N}";
        try
        {
            await ChamarAsync(aClient,
                $"replacer/action/addRule/?description={nome}&enabled=true&matchType=REQ_HEADER&matchRegex=false" +
                $"&matchString={Uri.EscapeDataString(aSessao.Cabecalho)}&replacement={Uri.EscapeDataString(aSessao.Valor)}" +
                $"&initiators=&url={Uri.EscapeDataString(aRegexUrls)}",
                "configurar o login no ZAP");
            return nome;
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException)
        {
            // Sem Replacer (ou sem filtro por URL) o scan ainda leva a sessão das requisições semeadas
            aLogger.LogWarning("Replacer do ZAP indisponível; o login vai só nas requisições semeadas: {Erro}", ex.Message);
            return null;
        }
    }

    public async Task DesativarSessaoAsync(HttpClient aClient, string aNome)
    {
        try { await aClient.GetAsync(ZapApi($"replacer/action/removeRule/?description={aNome}")); }
        catch (Exception ex) { aLogger.LogWarning(ex, "Não consegui remover a regra {Nome} do ZAP", aNome); }
    }

    /// <summary>
    /// Espera as rotas semeadas aparecerem no contexto. O ZAP põe a requisição na árvore de sites um instante depois
    /// do sendRequest; com contexto vazio o active scan responde missing_parameter. Devolve quantas URLs o contexto tem.
    /// </summary>
    public async Task<int> AguardarUrlsNoContextoAsync(HttpClient aClient, string aNomeContexto, TimeSpan aLimite, CancellationToken aCt = default)
    {
        var fim = DateTime.UtcNow + aLimite;
        while (true)
        {
            var r = await ChamarAsync(aClient, $"context/view/urls/?contextName={aNomeContexto}", "ler as URLs do contexto", aCt);
            var total = r.TryGetProperty("urls", out var urls) && urls.ValueKind == JsonValueKind.Array ? urls.GetArrayLength() : 0;
            if (total > 0 || DateTime.UtcNow >= fim) return total;
            await Task.Delay(500, aCt);
        }
    }

    /// <summary>Ataca tudo o que está no contexto (só as rotas autorizadas que o ZAP já conhece).</summary>
    public async Task<string> IniciarActiveScanAsync(HttpClient aClient, string aContextId)
    {
        var r = await ChamarAsync(aClient,
            $"ascan/action/scan/?recurse=true&inScopeOnly=false&contextId={aContextId}",
            "iniciar o active scan");
        return r.GetProperty("scan").GetString()
            ?? throw new InvalidOperationException("O ZAP não devolveu o id do scan.");
    }

    public async Task<int> ObterProgressoAsync(HttpClient aClient, string aScanId, CancellationToken aCt)
    {
        var r = await ChamarAsync(aClient, $"ascan/view/status/?scanId={aScanId}", "ler o progresso", aCt);
        return int.TryParse(r.GetProperty("status").GetString(), out var p) ? p : 0;
    }

    public async Task PararScanAsync(HttpClient aClient, string aScanId)
    {
        try { await aClient.GetAsync(ZapApi($"ascan/action/stop/?scanId={aScanId}")); }
        catch (Exception ex) { aLogger.LogWarning(ex, "Não consegui parar o scan {ScanId} no ZAP", aScanId); }
    }

    /// <summary>Só os alertas gerados por ESTE scan (a sessão do ZAP guarda alertas de execuções anteriores).</summary>
    public async Task<List<ZapAlerta>> ObterAlertasDoScanAsync(HttpClient aClient, string aScanId, CancellationToken aCt)
    {
        var r = await ChamarAsync(aClient, $"ascan/view/alertsIds/?scanId={aScanId}", "listar os alertas do scan", aCt);
        var alertas = new List<ZapAlerta>();
        foreach (var idAlerta in r.GetProperty("alertsIds").EnumerateArray().Take(1000))
        {
            var a = await ChamarAsync(aClient, $"alert/view/alert/?id={idAlerta.GetString()}", "ler um alerta", aCt);
            alertas.Add(Mapear(a.GetProperty("alert")));
        }
        return alertas;
    }

    private static ZapAlerta Mapear(JsonElement aItem) => new()
    {
        AlertId = aItem.TryGetProperty("alertRef", out var ar) && int.TryParse(ar.ToString().Split('-')[0], out var arv) ? arv : 0,
        Nome = aItem.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "",
        Risco = aItem.TryGetProperty("risk", out var r) ? r.GetString() ?? "" : "",
        Url = aItem.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "",
        Parametro = aItem.TryGetProperty("param", out var p) ? p.GetString() : null,
        Evidencia = aItem.TryGetProperty("evidence", out var e) ? e.GetString() : null,
        Solucao = aItem.TryGetProperty("solution", out var s) ? s.GetString() : null,
        Referencia = aItem.TryGetProperty("reference", out var ref1) ? ref1.GetString() : null,
        CweId = aItem.TryGetProperty("cweid", out var cwe) && int.TryParse(cwe.GetString(), out var cv) ? cv : null,
        WascId = aItem.TryGetProperty("wascid", out var wasc) && int.TryParse(wasc.GetString(), out var wv) ? wv : null,
        Tags = aItem.TryGetProperty("tags", out var t) ? t.GetRawText() : null,
    };
}

public class ZapAlerta
{
    public int AlertId { get; set; }
    public string Nome { get; set; } = "";
    public string Risco { get; set; } = ""; // High | Medium | Low | Informational
    public string Url { get; set; } = "";
    public string? Parametro { get; set; }
    public string? Evidencia { get; set; }
    public string? Solucao { get; set; }
    public string? Referencia { get; set; }
    public int? CweId { get; set; }
    public int? WascId { get; set; }
    public string? Tags { get; set; }

    public string CategoriaFromTags()
    {
        if (Nome.Contains("SQL", StringComparison.OrdinalIgnoreCase)) return "SQLi";
        if (Nome.Contains("XSS") || Nome.Contains("Cross-Site Scripting")) return "XSS";
        if (Nome.Contains("CSRF") || Nome.Contains("Anti-CSRF")) return "CSRF";
        if (Nome.Contains("JWT") || Nome.Contains("Bearer")) return "JWT";
        if (Nome.Contains("Path") || Nome.Contains("Traversal")) return "PathTraversal";
        if (Nome.Contains("Misconfig") || Nome.Contains("Information") || Nome.Contains("Version")) return "Misconfig";
        return "Misconfig";
    }

    public string SeveridadeNormalizada() => Risco switch
    {
        "High" => "High",
        "Medium" => "Medium",
        "Low" => "Low",
        "Informational" => "Info",
        _ => "Medium"
    };
}

// ============================================================
// WORKER: DAST
// ============================================================

public record DastJob(int RunId, List<string> Vetores, string Modo);

/// <summary>O que a fila persistida guarda em Job.Payload para um job de Dast.</summary>
public record DastPayload(List<string> Vetores, string Modo);

public class DastJobWorker(
    IServiceScopeFactory aScopeFactory,
    ZapOrchestratorService aZap,
    ILogger<DastJobWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    protected override TipoJob Tipo => TipoJob.Dast;
    protected override int Concorrencia => 1; // o ZAP é um recurso único

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        var payload = string.IsNullOrWhiteSpace(aJob.Payload)
            ? new DastPayload([], "Rapido")
            : JsonSerializer.Deserialize<DastPayload>(aJob.Payload!) ?? new DastPayload([], "Rapido");
        await ProcessarAsync(new DastJob((int)aJob.RunId!, payload.Vetores, payload.Modo), aCt);
        return StatusJob.Concluido;
    }

    /// <summary>Contrato OpenAPI do alvo (com a sessão, se houver: Swagger protegido também serve). null = não achou.</summary>
    private static async Task<string?> BaixarContratoAsync(HttpClient aHttp, Alvo aAlvo, Services.SessaoAlvo? aSessao, CancellationToken aCt)
    {
        var urls = Services.RotaDiscoveryService.MontarUrls(Services.RotaDiscoveryService.MontarBases(aAlvo), aAlvo.SwaggerUrl)
            .Where(u => !u.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
            .Append(aAlvo.BaseRotas + "/v3/api-docs");
        foreach (var url in urls)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                if (aSessao != null) req.Headers.TryAddWithoutValidation(aSessao.Cabecalho, aSessao.Valor);
                using var resp = await aHttp.SendAsync(req, aCt);
                if (!resp.IsSuccessStatusCode) continue;
                var corpo = await resp.Content.ReadAsStringAsync(aCt);
                if (corpo.Length < 8_000_000 && corpo.TrimStart().StartsWith('{') && corpo.Contains("\"paths\"")) return corpo;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { }
        }
        return null;
    }

    private async Task ProcessarAsync(DastJob aJob, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var runRepo  = scope.ServiceProvider.GetRequiredService<IRunRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();
        using var zap = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        string? contexto = null;
        string? regraLogin = null;
        string? scanAtivo = null;

        try
        {
            var run = await runRepo.BuscarDastAsync(aJob.RunId);
            if (run == null || run.Status == "Cancelado") return;
            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId);
            if (alvo == null) return;

            // Só ataca o que foi autorizado no cadastro do alvo
            var rotas = alvo.Rotas.Where(r => r.PermiteAtaque).ToList();
            if (rotas.Count == 0)
            {
                await runRepo.RegistrarErroDastAsync(aJob.RunId, "Nenhuma rota do alvo está marcada para DAST.");
                return;
            }

            await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 5, "Rodando");

            var (zapOk, zapMotivo) = await aZap.IniciarDaemonAsync(aCt);
            if (!zapOk)
            {
                await runRepo.RegistrarErroDastAsync(aJob.RunId, zapMotivo);
                aLogger.LogError("ZAP indisponível para RunDast {Id}: {Motivo}", aJob.RunId, zapMotivo);
                return;
            }

            // Login no alvo (credencial de laboratório) e contrato OpenAPI para montar corpos e querystrings
            var urlBase = alvo.BaseRotas;
            var diretoHandler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
            ProxySaida.AplicarEm(diretoHandler);
            using var direto = new HttpClient(diretoHandler) { Timeout = TimeSpan.FromSeconds(15) };
            direto.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Dast/1.0");
            Services.SessaoAlvo? sessao = null;
            if (!string.IsNullOrWhiteSpace(alvo.CredencialLabUsuario) && !string.IsNullOrWhiteSpace(alvo.CredencialLabSenhaHash))
            {
                var senha = scope.ServiceProvider.GetRequiredService<Services.CredencialLabProtector>().Revelar(alvo.CredencialLabSenhaHash);
                if (senha == null)
                    aLogger.LogWarning("DAST Run {Id}: a senha de laboratório do alvo {Alvo} está no formato antigo; recadastre para o DAST entrar logado", aJob.RunId, alvo.Nome);
                else
                    sessao = await Services.LoginAlvo.EntrarAsync(direto, alvo, alvo.CredencialLabUsuario, senha, aLogger, aCt);
            }
            var contrato = await BaixarContratoAsync(direto, alvo, sessao, aCt);
            var exemplos = contrato != null ? Services.ExemplosOpenApi.Montar(contrato) : [];

            // Contexto restrito às rotas autorizadas (e o login só vale para elas)
            var regexRotas = ZapOrchestratorService.RegexRotas(urlBase, rotas.Select(r => r.Caminho));
            (contexto, var contextId) = await aZap.CriarContextoAsync(zap, regexRotas);
            if (sessao != null) regraLogin = await aZap.AtivarSessaoAsync(zap, sessao, regexRotas);
            await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 10, "Rodando");

            // Semeia as rotas (o active scan só ataca o que o ZAP já conhece)
            var semeadas = 0;
            var comExemplo = 0;
            string? primeiraFalha = null;
            foreach (var rota in rotas)
            {
                var exemplo = exemplos.GetValueOrDefault(Services.ExemplosOpenApi.Chave(rota.Metodo, rota.Caminho));
                try
                {
                    if (!await aZap.SemearRotaAsync(zap, urlBase, rota, exemplo, sessao, aCt)) continue;
                    semeadas++;
                    if (exemplo != null) comExemplo++;
                }
                catch (InvalidOperationException ex) { primeiraFalha ??= ex.Message; }
            }
            aLogger.LogInformation("DAST Run {Id}: login {Login}, contrato OpenAPI {Contrato}, {Semeadas} rota(s) semeada(s), {ComExemplo} com exemplo",
                aJob.RunId, sessao?.ToString() ?? "não", contrato != null ? "sim" : "não", semeadas, comExemplo);
            if (semeadas == 0)
                throw new InvalidOperationException(
                    $"O ZAP não conseguiu acessar nenhuma rota autorizada de {urlBase}. {primeiraFalha ?? "Só há rotas DELETE marcadas."}");
            await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 15, "Rodando");

            // Com poucas rotas o scan começaria antes de o ZAP registrar as semeadas (missing_parameter)
            if (await aZap.AguardarUrlsNoContextoAsync(zap, contexto, TimeSpan.FromSeconds(20), aCt) == 0)
                throw new InvalidOperationException(
                    $"O ZAP enviou {semeadas} rota(s) para {urlBase}, mas nenhuma entrou no contexto do scan. " +
                    "Confira se a URL base do alvo é a mesma que o site usa (http/https, www, porta) e se o site não redireciona para outro endereço.");

            // Sem token de propósito: cancelar no meio desta chamada deixaria um scan rodando sem sabermos o id.
            aCt.ThrowIfCancellationRequested();
            var scanId = await aZap.IniciarActiveScanAsync(zap, contextId);
            scanAtivo = scanId;
            await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 20, "Rodando", scanId);

            // Acompanha (respeita cancelamento e Dast:TimeoutSegundos)
            var limite = DateTime.UtcNow.AddSeconds(aZap.TimeoutSegundos);
            var esgotou = true;
            while (DateTime.UtcNow < limite)
            {
                var progresso = await aZap.ObterProgressoAsync(zap, scanId, aCt);
                await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 20 + (int)(progresso * 0.75), "Rodando");
                if (progresso >= 100) { esgotou = false; scanAtivo = null; break; }
                await Task.Delay(3000, aCt);
            }
            if (esgotou)
            {
                await aZap.PararScanAsync(zap, scanId);
                scanAtivo = null;
                aLogger.LogWarning("DAST Run {Id}: tempo limite de {S}s atingido; alertas parciais", aJob.RunId, aZap.TimeoutSegundos);
            }

            // Coleta só os alertas deste scan
            await runRepo.AtualizarProgressoDastAsync(aJob.RunId, 95, "Rodando");
            var alertas = await aZap.ObterAlertasDoScanAsync(zap, scanId, aCt);

            foreach (var alerta in alertas)
            {
                await runRepo.SalvarAlertaDastAsync(new AlertaDast
                {
                    RunDastId  = aJob.RunId,
                    ZapAlertId = alerta.AlertId,
                    Nome       = alerta.Nome,
                    Categoria  = alerta.CategoriaFromTags(),
                    Severidade = alerta.SeveridadeNormalizada(),
                    Url        = alerta.Url,
                    Parametro  = alerta.Parametro,
                    Evidencia  = alerta.Evidencia?[..Math.Min(alerta.Evidencia.Length, 2000)],
                    Solucao    = alerta.Solucao,
                    Referencia = alerta.Referencia,
                    CweId      = alerta.CweId,
                    WascId     = alerta.WascId
                });
            }

            await runRepo.ConcluirDastAsync(aJob.RunId, "Concluido");
            aLogger.LogInformation("DAST Run {Id} concluído: {Rotas} rota(s), {Count} alerta(s)", aJob.RunId, semeadas, alertas.Count);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            aLogger.LogError(ex, "Erro no DastJobWorker RunId={RunId}", aJob.RunId);
            await runRepo.RegistrarErroDastAsync(aJob.RunId,
                ex is InvalidOperationException ? ex.Message : ex.GetBaseException().Message);
        }
        finally
        {
            // Cancelado ou com erro no meio do scan: sem isto o ZAP seguiria atacando o alvo sozinho.
            if (scanAtivo != null)
            {
                await aZap.PararScanAsync(zap, scanAtivo);
                aLogger.LogInformation("DAST Run {Id}: scan {ScanId} parado no ZAP", aJob.RunId, scanAtivo);
            }
            if (regraLogin != null) await aZap.DesativarSessaoAsync(zap, regraLogin);
            if (contexto != null) await aZap.RemoverContextoAsync(zap, contexto);
        }
    }
}

// ============================================================
// WORKER: CARGA (NBomber)
// ============================================================

public class CargaJobWorker(
    IServiceScopeFactory aScopeFactory,
    ILogger<CargaJobWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    private const int MinimoParaAbortar = 20;

    protected override TipoJob Tipo => TipoJob.Carga;
    protected override int Concorrencia => 1;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        // Fase 1.6: só uma carga por alvo. Se já tem outra rodando, reagenda sem contar tentativa.
        var fila = aSp.GetRequiredService<IJobQueue>();
        if (aJob.AlvoId is { } alvoId && await fila.TemCargaAtivaAsync(alvoId, aJob.Id, aCt))
        {
            await fila.ReagendarAsync(aJob.Id, DateTime.UtcNow.AddMinutes(2), aCt);
            throw new JobReagendadoException();
        }

        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var runRepo  = scope.ServiceProvider.GetRequiredService<IRunRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();

        try
        {
            var run = await runRepo.BuscarCargaAsync(aRunId);
            if (run == null) return;
            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId);
            if (alvo == null) return;

            await runRepo.AtualizarProgressoCargaAsync(aRunId, 5, "Rodando");

            // Rotas de carga permitidas
            var rotasCarga = alvo.Rotas.Where(r => r.PermiteCarga && r.Metodo == "GET").ToList();
            if (!rotasCarga.Any())
                rotasCarga.Add(new AlvoRota { Caminho = alvo.HealthPath, Metodo = "GET" });

            var urlAlvo = alvo.BaseRotas;
            var amostras = new List<AmostraLatencia>();
            var totalOk = 0L; var totalErr = 0L;
            var latencias = new List<long>();
            // Distribuição de status HTTP: "0" = exceção/timeout/sem resposta (ver AnaliseCarga).
            var statusCodes = new ConcurrentDictionary<int, long>();
            void ContarStatus(int aCodigo) => statusCodes.AddOrUpdate(aCodigo, 1, (_, v) => v + 1);

            // Cenário NBomber
            var scenario = Scenario.Create("carga_rad", async ctx =>
            {
                // Cancelado pelo usuário ou acima do limite de erro: encerra a carga de verdade, sem nova requisição.
                if (aCt.IsCancellationRequested || run.Abortado)
                {
                    ctx.StopCurrentTest(aCt.IsCancellationRequested ? "Cancelado pelo usuário" : run.MotivoAbort ?? "Limite de erro");
                    await Task.Delay(500, CancellationToken.None);
                    return Response.Ok();
                }
                var idx = Math.Abs(ctx.ScenarioInfo.InstanceId.GetHashCode()) % rotasCarga.Count;
                var rota = rotasCarga[idx];
                using var handler = new HttpClientHandler();
                ProxySaida.AplicarEm(handler); // carga pelo proxy residencial, se ligado
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
                var sw = Stopwatch.StartNew();
                try
                {
                    var resp = await http.GetAsync(urlAlvo + rota.Caminho, aCt);
                    sw.Stop();
                    latencias.Add(sw.ElapsedMilliseconds);
                    ContarStatus((int)resp.StatusCode);
                    if (resp.IsSuccessStatusCode) Interlocked.Increment(ref totalOk);
                    else Interlocked.Increment(ref totalErr);
                    return resp.IsSuccessStatusCode ? Response.Ok() : Response.Fail();
                }
                catch
                {
                    sw.Stop();
                    ContarStatus(AnaliseCarga.SemResposta);
                    Interlocked.Increment(ref totalErr);
                    return Response.Fail();
                }
            })
            .WithLoadSimulations(
                Simulation.RampingConstant(copies: run.VusMaximo, during: TimeSpan.FromSeconds(run.DuracaoSegundos / 5)),
                Simulation.KeepConstant(copies: run.VusMaximo, during: TimeSpan.FromSeconds(run.DuracaoSegundos * 4 / 5))
            );

            // Callback de progresso a cada segundo
            var segundoAtual = 0;
            using var progressTimer = new System.Timers.Timer(1000);
            progressTimer.Elapsed += async (_, _) =>
            {
                segundoAtual++;
                var total = totalOk + totalErr;
                var errRate = total > 0 ? (decimal)totalErr / total * 100 : 0;

                // Guardrail: abortar se erro > limiar. Com poucas respostas, uma falha isolada não derruba a carga.
                if (total >= MinimoParaAbortar && errRate > run.LimiarAbortErro)
                {
                    aLogger.LogWarning("Carga {Id}: erro rate {Rate}% > limiar {Limiar}% — abortando", aRunId, errRate, run.LimiarAbortErro);
                    run.Abortado = true;
                    run.MotivoAbort = $"Taxa de erro {errRate:F1}% ultrapassou limiar de {run.LimiarAbortErro}%";
                    progressTimer.Stop();
                }

                var sorted = latencias.OrderBy(l => l).ToList();
                if (!sorted.Any()) return;
                var p50 = sorted[(int)(sorted.Count * 0.50)];
                var p95 = sorted[(int)(sorted.Count * 0.95)];
                var p99 = sorted[Math.Min((int)(sorted.Count * 0.99), sorted.Count - 1)];

                var amostra = new AmostraLatencia
                {
                    RunCargaId = aRunId,
                    Segundo = segundoAtual,
                    P50Ms = (int)p50, P95Ms = (int)p95, P99Ms = (int)p99,
                    Rps = total > 0 ? (decimal)total / segundoAtual : 0,
                    TaxaErro = errRate
                };
                amostras.Add(amostra);
                try
                {
                    await runRepo.SalvarAmostraLatenciaAsync(amostra);
                    await runRepo.AtualizarProgressoCargaAsync(
                        aRunId,
                        Math.Min(95, (int)(segundoAtual * 90.0 / run.DuracaoSegundos)),
                        "Rodando");
                }
                catch (Exception ex)
                {
                    aLogger.LogWarning(ex, "Carga {Id}: falha ao gravar amostra no segundo {Segundo}", aRunId, segundoAtual);
                }
            };
            progressTimer.Start();

            // Executar NBomber
            aCt.ThrowIfCancellationRequested();
            var stats = NBomberRunner
                .RegisterScenarios(scenario)
                .WithoutReports()
                .Run();

            progressTimer.Stop();
            aCt.ThrowIfCancellationRequested();

            // Calcular métricas finais
            var sorted2 = latencias.OrderBy(l => l).ToList();
            run.TotalRequests = totalOk + totalErr;
            run.TaxaErro = run.TotalRequests > 0 ? (decimal)totalErr / run.TotalRequests * 100 : 0;
            run.RpsMedio = run.TotalRequests > 0 ? (decimal)run.TotalRequests / (run.Abortado ? Math.Max(1, segundoAtual) : run.DuracaoSegundos) : 0;
            run.LatenciaP50Ms = sorted2.Any() ? (int)sorted2[(int)(sorted2.Count * 0.50)] : 0;
            run.LatenciaP95Ms = sorted2.Any() ? (int)sorted2[(int)(sorted2.Count * 0.95)] : 0;
            run.LatenciaP99Ms = sorted2.Any() ? (int)sorted2[Math.Min((int)(sorted2.Count * 0.99), sorted2.Count - 1)] : 0;
            run.Status = run.Abortado ? "Abortado" : "Concluido";
            run.StatusCodesJson = statusCodes.IsEmpty
                ? null
                : AnaliseCarga.Serializar(statusCodes.ToDictionary(kv => kv.Key, kv => kv.Value));

            await runRepo.ConcluirCargaAsync(run);
            aLogger.LogInformation("Carga {Id}: {Total} requests, p95={P95}ms, erro={Erro}%",
                aRunId, run.TotalRequests, run.LatenciaP95Ms, run.TaxaErro);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            aLogger.LogError(ex, "Erro no CargaJobWorker RunId={RunId}", aRunId);
            await runRepo.AtualizarProgressoCargaAsync(aRunId, 0, "Erro");
        }
    }
}
