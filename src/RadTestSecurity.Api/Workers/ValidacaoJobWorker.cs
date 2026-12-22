using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Connectors;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Validacao;
// Bloco B: Models.SessaoAlvo (novo, matriz de autenticação) convive com este; aqui é o antigo.
using SessaoAlvo = RadTestSecurity.Api.Services.SessaoAlvo;

namespace RadTestSecurity.Api.Workers;

/// <summary>
/// Provas controladas e autorizadas: exposição, leitura/gravação sem JWT e vazamento de erro.
/// Não envia payload de injeção nem altera o banco do alvo via SQLi.
/// </summary>
public class ValidacaoJobWorker(
    IServiceScopeFactory aScopeFactory,
    ILogger<ValidacaoJobWorker> aLogger) : JobWorkerBase(aScopeFactory, aLogger)
{
    protected override TipoJob Tipo => TipoJob.Validacao;
    protected override int Concorrencia => 2;

    protected override async Task<StatusJob> ExecutarAsync(JobReserva aJob, IServiceProvider aSp, CancellationToken aCt)
    {
        await ProcessarAsync((int)aJob.RunId!, aCt);
        return StatusJob.Concluido;
    }

    private async Task ProcessarAsync(int aRunId, CancellationToken aCt)
    {
        using var scope = aScopeFactory.CreateScope();
        var runRepo = scope.ServiceProvider.GetRequiredService<IRunRepository>();
        var alvoRepo = scope.ServiceProvider.GetRequiredService<IAlvoRepository>();

        try
        {
            var run = await runRepo.BuscarValidacaoAsync(aRunId);
            if (run == null) return;

            var alvo = await alvoRepo.BuscarPorIdAsync(run.AlvoId);
            if (alvo == null) return;

            // Trava extra: run enfileirada antes de o alvo virar Cliente também não roda
            if (alvo.Ambiente == "Cliente")
            {
                run.Status = "Erro";
                run.ResumoNarrativa = "⛔ Execução bloqueada: alvo em ambiente Cliente.";
                await runRepo.ConcluirValidacaoAsync(run);
                return;
            }

            // Dev/Homolog são sistemas nossos em teste: o relatório mostra o dado real, completo
            var completo = alvo.Ambiente is "Dev" or "Homolog";

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 5, "Rodando");

            using var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, _, _, _) => true
            };
            ProxySaida.AplicarEm(handler);
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-ValidacaoInteligente/1.0");
            http.DefaultRequestHeaders.Add("X-RadTestSecurity", "prova-controlada");

            var resultados = new List<ResultadoValidacao>();
            var urlBase = alvo.BaseRotas;

            await ExecutarExposicoesAsync(http, urlBase, alvo, resultados, completo, aCt);
            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 35, "Rodando");

            var factory = scope.ServiceProvider.GetRequiredService<ConectorFactory>();
            var rotas = alvo.Rotas
                .Where(r => (r.PermiteAtaque || r.TipoRota == "Autenticada") && !EhArquivoEstatico(r.Caminho))
                .ToList();
            if (!rotas.Any())
                rotas = ValidacaoService.CatalogoConector(alvo, factory);

            var i = 0;
            foreach (var rota in rotas)
            {
                aCt.ThrowIfCancellationRequested();
                await ProvarRotaAsync(http, urlBase, rota, resultados, completo, aCt);
                i++;
                var pct = 35 + (int)(50.0 * i / Math.Max(rotas.Count, 1));
                await runRepo.AtualizarProgressoValidacaoAsync(aRunId, Math.Min(pct, 85), "Rodando");
            }

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 86, "Rodando");
            await ProvarAutorizacaoAsync(scope.ServiceProvider, alvo, resultados, aCt);

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 87, "Rodando");
            await ProvarEscalonamentoAsync(scope.ServiceProvider, alvo, resultados, aCt);

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 88, "Rodando");
            await ProvarJwtEIdorAsync(scope.ServiceProvider, alvo, urlBase, resultados, aCt);

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 89, "Rodando");
            await ProvarInjecaoRefletidaAsync(scope.ServiceProvider, alvo, urlBase, resultados, aCt);

            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 90, "Rodando");
            await ExecutarFuzzingAsync(scope.ServiceProvider, alvo, resultados, aCt);

            await CruzarDastAsync(runRepo, alvo.Id, resultados, completo);

            aCt.ThrowIfCancellationRequested();
            foreach (var item in resultados)
            {
                item.RunValidacaoId = aRunId;
                await runRepo.SalvarResultadoValidacaoAsync(item);
            }

            run.Status = "Concluido";
            run.TotalProvas = resultados.Count;
            run.ConseguiuLer = resultados.Count(r => r.TipoProva == "LeituraSemAuth" && r.Conseguiu);
            run.ConseguiuGravar = resultados.Count(r => r.TipoProva == "GravacaoSemAuth" && r.Conseguiu);
            run.Exposicoes = resultados.Count(r => r.TipoProva == "Exposicao" && r.Conseguiu);
            run.IndicadoresInjecao = resultados.Count(r => r.TipoProva == "IndicadorDast");
            run.ResumoNarrativa = MontarNarrativa(alvo, run, resultados);
            await runRepo.ConcluirValidacaoAsync(run);

            aLogger.LogInformation(
                "Validação {Id} alvo {Alvo}: leu={Ler} gravou={Gravar} expo={Expo} dast={Dast}",
                aRunId, alvo.Nome, run.ConseguiuLer, run.ConseguiuGravar, run.Exposicoes, run.IndicadoresInjecao);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            aLogger.LogError(ex, "Erro no ValidacaoJobWorker RunId={RunId}", aRunId);
            await runRepo.AtualizarProgressoValidacaoAsync(aRunId, 0, "Erro");
        }
    }

    // ─── Fuzzing pelo contrato OpenAPI ──────────────────────────

    public const string TipoFuzzing = "Fuzzing";
    public const string TipoFuzzingResumo = "FuzzingResumo";
    private const int MaxRequisicoesFuzz = 1500;

    private static readonly string[] _naoFuzzar =
        ["login", "logout", "signin", "auth", "token", "senha", "password", "refresh", "health", "swagger", "openapi", "hangfire"];

    /// <summary>
    /// Fuzzing guiado pelo contrato: só operações de rotas com permissão de ataque, sem DELETE, sem login
    /// (não bloquear a conta) e sem nomes de ação com efeito. Com a credencial de laboratório, entra antes
    /// para chegar à validação de verdade (senão quase tudo para no 401).
    /// </summary>
    private async Task ExecutarFuzzingAsync(IServiceProvider aSp, Alvo aAlvo, List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Fuzzing/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "fuzzing-contrato");

        SessaoAlvo? sessao = null;
        if (!string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) && !string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash))
        {
            var senha = aSp.GetRequiredService<CredencialLabProtector>().Revelar(aAlvo.CredencialLabSenhaHash);
            if (senha != null) sessao = await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLabUsuario!, senha, aLogger, aCt);
        }

        var contrato = await ContratoOpenApi.BaixarAsync(http, aAlvo, sessao, aCt);
        if (contrato == null)
        {
            aResultados.Add(ResumoFuzz("Fuzzing não rodou: não achei o contrato OpenAPI (swagger.json) do alvo. " +
                "Preencha Swagger URL no cadastro do alvo ou rode Descobrir no ambiente."));
            return;
        }

        var autorizadas = aAlvo.Rotas.Where(r => r.PermiteAtaque)
            .Select(r => ExemplosOpenApi.Chave(r.Metodo, r.Caminho))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var todas = FuzzOpenApi.LerOperacoes(contrato);
        var operacoes = todas
            .Where(o => o.Metodo != "DELETE"
                        && autorizadas.Contains(ExemplosOpenApi.Chave(o.Metodo, o.Caminho))
                        && !_naoFuzzar.Any(p => o.Caminho.Contains(p, StringComparison.OrdinalIgnoreCase))
                        && !RotasDoFront.EhArriscado(o.Caminho))
            .ToList();

        if (operacoes.Count == 0)
        {
            aResultados.Add(ResumoFuzz($"Fuzzing não rodou: o contrato tem {todas.Count} operação(ões), mas nenhuma está liberada para ataque no alvo " +
                "(marque DAST nas rotas). DELETE, login e rotas com nome de ação (gerar, enviar, excluir…) ficam sempre de fora."));
            return;
        }

        var planos = operacoes
            .SelectMany(o => FuzzOpenApi.Casos(o).Select(c => (Op: o, Caso: c)))
            .Take(MaxRequisicoesFuzz)
            .ToList();

        var achados = new ConcurrentDictionary<(string, string, FalhaFuzz), (CasoFuzz Caso, int Status, string Corpo, TimeSpan Duracao, int Vezes)>();
        var semLogin = 0;
        using var limite = new SemaphoreSlim(4);
        await Task.WhenAll(planos.Select(async p =>
        {
            await limite.WaitAsync(aCt);
            try
            {
                var (status, corpo, duracao) = await EnviarFuzzAsync(http, aAlvo.BaseRotas + p.Caso.CaminhoEQuery, p.Op.Metodo, p.Caso.Corpo, sessao, aCt);
                if (status is 401 or 403) Interlocked.Increment(ref semLogin);
                if (FuzzOpenApi.Avaliar(p.Op.Metodo, p.Caso, status, corpo, duracao) is { } falha)
                    achados.AddOrUpdate((p.Op.Metodo, p.Op.Caminho, falha),
                        _ => (p.Caso, status, corpo, duracao, 1),
                        (_, atual) => atual with { Vezes = atual.Vezes + 1 });
            }
            finally { limite.Release(); }
        }));

        foreach (var ((metodo, caminho, falha), a) in achados.OrderBy(x => (int)x.Key.Item3).ThenBy(x => x.Key.Item2))
        {
            var vazado = FuzzOpenApi.TrechoVazado(a.Corpo);
            var statusTexto = a.Status == 0 ? "sem resposta" : $"HTTP {a.Status}";
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = TipoFuzzing,
                Metodo = metodo,
                Rota = caminho.Length > 500 ? caminho[..500] : caminho,
                Conseguiu = true,
                StatusHttp = a.Status,
                Impacto = FuzzOpenApi.Severidade(falha),
                Detalhe = $"{FuzzOpenApi.Titulo(falha)}: {a.Caso.Descricao} → {statusTexto}" +
                          (falha == FalhaFuzz.Lento ? $" em {a.Duracao.TotalSeconds:0.0}s" : "") +
                          (a.Vezes > 1 ? $" ({a.Vezes} casos desta rota deram o mesmo)" : "") + ".",
                Evidencia = MontarEvidenciaFuzz(metodo, a.Caso, a.Status, a.Corpo, vazado),
                Recomendacao = FuzzOpenApi.Recomendacao(falha),
            });
        }

        var resumo = $"Fuzzing pelo contrato OpenAPI: {planos.Count} requisição(ões) inválidas em {operacoes.Count} operação(ões) " +
                     $"({(sessao != null ? $"com login de laboratório via {sessao.RotaLogin}" : "SEM login")}). ";
        resumo += achados.IsEmpty
            ? "Nenhum erro 500, vazamento ou dado inválido aceito."
            : $"{achados.Count} falha(s) em {achados.Keys.Select(k => k.Item1 + k.Item2).Distinct().Count()} rota(s).";
        if (sessao == null && semLogin > planos.Count / 2)
            resumo += $" {semLogin} pedido(s) pararam no 401/403: cadastre a credencial de laboratório (Perfil A) para o fuzzing chegar à validação das rotas.";
        if (operacoes.Count * FuzzOpenApi.MaxCasosPorOperacao > MaxRequisicoesFuzz)
            resumo += $" Limite de {MaxRequisicoesFuzz} requisições atingido: parte das operações ficou de fora.";
        aResultados.Add(ResumoFuzz(resumo));

        aLogger.LogInformation("Fuzzing alvo {Alvo}: {Req} requisições, {Ops} operações, {Falhas} falhas",
            aAlvo.Nome, planos.Count, operacoes.Count, achados.Count);
    }

    private static ResultadoValidacao ResumoFuzz(string aTexto) => new()
    {
        TipoProva = TipoFuzzingResumo, Metodo = "GET", Rota = "(contrato OpenAPI)", Conseguiu = false, Impacto = "Info", Detalhe = aTexto,
    };

    private static async Task<(int Status, string Corpo, TimeSpan Duracao)> EnviarFuzzAsync(
        HttpClient aHttp, string aUrl, string aMetodo, string? aCorpo, SessaoAlvo? aSessao, CancellationToken aCt)
    {
        var relogio = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            using var req = new HttpRequestMessage(new HttpMethod(aMetodo), aUrl);
            if (aSessao != null) req.Headers.TryAddWithoutValidation(aSessao.Cabecalho, aSessao.Valor);
            if (aCorpo != null) req.Content = new StringContent(aCorpo, Encoding.UTF8, "application/json");
            using var res = await aHttp.SendAsync(req, aCt);
            var corpo = await res.Content.ReadAsStringAsync(aCt);
            return ((int)res.StatusCode, corpo.Length > 20_000 ? corpo[..20_000] : corpo, relogio.Elapsed);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            return (0, ex.GetBaseException().Message, relogio.Elapsed);
        }
    }

    private static string MontarEvidenciaFuzz(string aMetodo, CasoFuzz aCaso, int aStatus, string aCorpo, string? aVazado)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Requisição: {aMetodo} {(aCaso.CaminhoEQuery.Length > 300 ? aCaso.CaminhoEQuery[..300] + "…" : aCaso.CaminhoEQuery)}");
        if (aCaso.Corpo != null)
            sb.AppendLine($"Corpo enviado: {(aCaso.Corpo.Length > 600 ? aCaso.Corpo[..600] + $"… ({aCaso.Corpo.Length} caracteres)" : aCaso.Corpo)}");
        sb.AppendLine();
        sb.AppendLine(aStatus == 0 ? "Sem resposta:" : $"Resposta HTTP {aStatus}:");
        sb.AppendLine(aVazado ?? (aCorpo.Length > 1500 ? aCorpo[..1500] + "…" : aCorpo));
        return sb.ToString().TrimEnd();
    }

    /// IDOR: precisa das duas credenciais de laboratório (Perfil A e Perfil B) no alvo.
    private async Task ProvarAutorizacaoAsync(IServiceProvider aSp, Alvo aAlvo, List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        if (string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash) ||
            string.IsNullOrWhiteSpace(aAlvo.CredencialLab2Usuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLab2SenhaHash))
            return; // sem os dois perfis o teste não se aplica (a narrativa explica)

        var protector = aSp.GetRequiredService<CredencialLabProtector>();
        var senhaA = protector.Revelar(aAlvo.CredencialLabSenhaHash);
        var senhaB = protector.Revelar(aAlvo.CredencialLab2SenhaHash);

        // Cliente próprio, SEM cookies compartilhados: a sessão do A não pode vazar para os pedidos do B
        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Autorizacao/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "prova-autorizacao");

        var sessaoA = senhaA == null ? null : await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLabUsuario!, senhaA, aLogger, aCt);
        var sessaoB = senhaB == null ? null : await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLab2Usuario!, senhaB, aLogger, aCt);
        if (sessaoA == null || sessaoB == null)
        {
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = ProvaAutorizacao.TipoAcessoCruzado,
                Metodo = "POST",
                Rota = "(login)",
                Impacto = "Info",
                Detalhe = $"🟡 Teste de autorização não rodou: não consegui entrar com o {(sessaoA == null ? "Perfil A" : "Perfil B")}. " +
                          "Confira usuário/senha de laboratório no cadastro do alvo e se a rota de login está cadastrada.",
            });
            return;
        }

        var provas = await ProvaAutorizacao.ExecutarAsync(http, aAlvo, sessaoA, sessaoB, aCt);
        aResultados.AddRange(provas);
        aLogger.LogInformation("Autorização alvo {Alvo}: {Total} prova(s), {Brechas} brecha(s)",
            aAlvo.Nome, provas.Count, provas.Count(p => p.Conseguiu));
    }

    // ─── JWT (segredo fraco / sem TLS) + IDOR por parâmetro ──────
    // Precisam do Perfil A para obter um token; logam UMA vez só.

    private static readonly string[] _paramsEscopo =
        ["empresa", "empresaId", "codFunc", "clienteId", "cliente", "banco", "filial", "grupo", "id"];

    private async Task ProvarJwtEIdorAsync(IServiceProvider aSp, Alvo aAlvo, string aUrlBase,
        List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        if (string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash))
            return; // sem Perfil A não há token para analisar (a narrativa cobre)

        var senha = aSp.GetRequiredService<CredencialLabProtector>().Revelar(aAlvo.CredencialLabSenhaHash);
        if (senha == null) return;

        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-JwtIdor/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "prova-controlada");

        SessaoAlvo? sessao;
        try { sessao = await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLabUsuario!, senha, aLogger, aCt); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { return; }

        // Sem token Bearer (login por cookie, ou captcha barrou o login): nada a analisar.
        if (sessao == null || sessao.Cabecalho != "Authorization"
            || !sessao.Valor.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return;

        ProvarJwt(aAlvo, sessao, aResultados);
        await ProvarIdorParametroAsync(http, aAlvo, aUrlBase, sessao, aResultados, aCt);
    }

    /// <summary>Segredo HS256/384/512 fraco (crítico) ou JWT trafegando sem TLS (médio).</summary>
    private void ProvarJwt(Alvo aAlvo, SessaoAlvo aSessao, List<ResultadoValidacao> aResultados)
    {
        var token = aSessao.Valor["Bearer ".Length..].Trim();
        var alg = AnaliseJwt.AlgDoToken(token);

        if (alg is "HS256" or "HS384" or "HS512")
        {
            var issuer = AnaliseJwt.LerClaim(token, "iss");
            var candidatos = AnaliseJwt.Dicionario.Concat(AnaliseJwt.DerivadosDoAlvo(aAlvo.Nome, issuer));
            var segredo = AnaliseJwt.QuebrarSegredoHs256(token, candidatos);
            if (segredo != null)
            {
                var mascarado = segredo.Length <= 2 ? "***" : segredo[..2] + new string('*', Math.Min(segredo.Length - 2, 8));
                aResultados.Add(new ResultadoValidacao
                {
                    TipoProva = "JwtSegredoFraco",
                    Metodo = "GET",
                    Rota = "(token JWT)",
                    Conseguiu = true,
                    Impacto = "Critical",
                    Detalhe = $"O segredo {alg} do JWT é fraco (achado por dicionário): um atacante forja qualquer token, inclusive de administrador.",
                    Evidencia = $"Segredo: {mascarado} (mascarado) · alg={alg}",
                    Recomendacao = "Use uma chave aleatória de 256+ bits (não uma palavra). Gire a chave e invalide os tokens atuais.",
                });
                return;
            }
        }

        // Segredo não quebrado: se o token trafega sem TLS, ainda é interceptável.
        if (aAlvo.UrlBase.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "JwtSemTls",
                Metodo = "GET",
                Rota = "(token JWT)",
                Conseguiu = true,
                Impacto = "Medium",
                Detalhe = "O JWT trafega sem HTTPS: quem capturar a rede intercepta o token e assume a sessão.",
                Evidencia = $"Base do alvo em HTTP: {aAlvo.UrlBase} · alg={alg ?? "?"}",
                Recomendacao = "Sirva o alvo por HTTPS (TLS), mesmo interno, e ative HSTS.",
            });
    }

    /// <summary>IDOR por parâmetro: injeta parâmetros de escopo numa rota autenticada e vê se a resposta muda.</summary>
    private async Task ProvarIdorParametroAsync(HttpClient aHttp, Alvo aAlvo, string aUrlBase,
        SessaoAlvo aSessao, List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        var rota = aAlvo.Rotas.FirstOrDefault(r =>
            r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase)
            && r.TipoRota == "Autenticada"
            && !r.Caminho.Contains('{')
            && !EhArquivoEstatico(r.Caminho));
        if (rota == null) return; // sem rota GET autenticada concreta, o teste não se aplica

        var caminho = NormalizarCaminho(rota.Caminho);
        var url = aUrlBase + caminho;

        var (statusBase, corpoBase, _) = await EnviarFuzzAsync(aHttp, url, "GET", null, aSessao, aCt);
        if (statusBase is not (>= 200 and < 300)) return; // baseline precisa autenticar e trazer dado
        var tamBase = corpoBase.Length;

        var mudou = new List<string>();
        var requisicoes = 1;
        foreach (var p in _paramsEscopo)
        {
            if (requisicoes++ >= 12) break; // teto de volume
            aCt.ThrowIfCancellationRequested();
            var sep = url.Contains('?') ? "&" : "?";
            var (st, corpo, _) = await EnviarFuzzAsync(aHttp, $"{url}{sep}{p}=999999", "GET", null, aSessao, aCt);
            if (st is >= 200 and < 300 && tamBase > 0 && Math.Abs(corpo.Length - tamBase) > tamBase * 0.10)
                mudou.Add($"{p}=999999 → HTTP {st}, {corpo.Length} bytes (baseline {tamBase})");
        }

        if (mudou.Count > 0)
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "IdorParametro",
                Metodo = "GET",
                Rota = caminho,
                Conseguiu = true,
                Impacto = "High",
                Detalhe = $"A resposta de {caminho} mudou ao injetar parâmetro de escopo — possível IDOR por parâmetro. " +
                          "Confirme manualmente com dois usuários de empresas diferentes.",
                Evidencia = string.Join("\n", mudou),
                Recomendacao = "Derive o escopo (empresa/usuário) sempre do token no servidor; ignore parâmetros de escopo vindos do cliente.",
            });
        else
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "IdorParametro",
                Metodo = "GET",
                Rota = caminho,
                Conseguiu = false,
                Impacto = "Info",
                Detalhe = $"Escopo preso ao token: injetar parâmetros de escopo em {caminho} não mudou a resposta (bom sinal contra IDOR por parâmetro).",
            });
    }

    // ─── XSS refletido + SSTI (marcadores inofensivos) ───────────
    // Logam UMA vez com o Perfil A (se houver credencial); sem credencial, roda anônimo.
    // Injeta só marcadores de detecção; nenhuma injeção executa código nem altera estado.

    private static readonly string[] _paramsReflexo = ["q", "search", "busca", "nome", "msg"];
    private const int MaxPontosInjecao = 5;

    private async Task ProvarInjecaoRefletidaAsync(IServiceProvider aSp, Alvo aAlvo, string aUrlBase,
        List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            AllowAutoRedirect = true,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Injecao/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "prova-controlada");

        // Com credencial, entra (UMA vez) para alcançar páginas autenticadas. Sem Bearer/sessão por captcha: segue anônimo.
        SessaoAlvo? sessao = null;
        if (!string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) && !string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash))
        {
            var senha = aSp.GetRequiredService<CredencialLabProtector>().Revelar(aAlvo.CredencialLabSenhaHash);
            if (senha != null)
            {
                try { sessao = await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLabUsuario!, senha, aLogger, aCt); }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { }
            }
        }

        // Pontos de injeção: rotas liberadas para ataque (GET, sem placeholder) × parâmetros refletidos comuns.
        var rotas = aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase) && r.PermiteAtaque
                        && !r.Caminho.Contains('{') && !EhArquivoEstatico(r.Caminho))
            .Select(r => r.Caminho).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var pontos = new List<(string Caminho, string Param)>();
        if (rotas.Count > 0)
            foreach (var r in rotas)
                foreach (var p in _paramsReflexo)
                    pontos.Add((r, p));
        else
            foreach (var p in _paramsReflexo)
                pontos.Add(("/", p));
        pontos = pontos.Take(MaxPontosInjecao).ToList();

        string Montar(string aCaminho, string aParam, string aValor)
        {
            var c = string.IsNullOrWhiteSpace(aCaminho) ? "/" : (aCaminho.StartsWith('/') ? aCaminho : "/" + aCaminho);
            var sep = c.Contains('?') ? "&" : "?";
            return aUrlBase + c + sep + aParam + "=" + Uri.EscapeDataString(aValor);
        }

        var rotasComXss = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rotasComSsti = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var requisicoes = 0;

        foreach (var (caminho, param) in pontos)
        {
            aCt.ThrowIfCancellationRequested();

            // XSS: marcador <rtsx-...> volta cru no HTML?
            if (!rotasComXss.Contains(caminho))
            {
                var marcador = AnaliseInjecao.NovoMarcador("rtsx");
                var bruto = AnaliseInjecao.MarcadorXssBruto(marcador);
                var (st, corpo, tipo) = await EnviarGetSessaoAsync(http, Montar(caminho, param, bruto), sessao, aCt);
                requisicoes++;
                if (AnaliseInjecao.EhRespostaHtml(tipo, corpo) && AnaliseInjecao.RefletiuSemEncoding(corpo, bruto))
                {
                    rotasComXss.Add(caminho);
                    aResultados.Add(new ResultadoValidacao
                    {
                        TipoProva = "XssRefletido",
                        Metodo = "GET",
                        Rota = caminho,
                        Conseguiu = true,
                        StatusHttp = st,
                        Impacto = "High",
                        Detalhe = $"O parâmetro '{param}' de {caminho} refletiu um marcador com '<' e '>' crus no HTML (sem encoding de saída): XSS refletido.",
                        Evidencia = $"Injetado em {param}: {bruto} (tag inofensiva) · HTTP {st} · voltou sem escapar em {TrechoAoRedor(corpo, bruto)}",
                        Recomendacao = "Codifique toda saída no HTML (HtmlEncoder/Razor faz isso por padrão). Nunca concatene entrada do usuário direto no HTML; aplique CSP como defesa extra.",
                    });
                }
            }

            // SSTI: marcador + {{7*7}} / ${7*7} volta avaliado como 49?
            if (!rotasComSsti.Contains(caminho))
            {
                var marcador = AnaliseInjecao.NovoMarcador("rtss");
                var esperado = AnaliseInjecao.EsperadoSsti(marcador);
                foreach (var payload in AnaliseInjecao.PayloadsSsti(marcador).Take(2))
                {
                    var (st, corpo, _) = await EnviarGetSessaoAsync(http, Montar(caminho, param, payload), sessao, aCt);
                    requisicoes++;
                    if (AnaliseInjecao.AvaliouExpressao(corpo, esperado))
                    {
                        rotasComSsti.Add(caminho);
                        aResultados.Add(new ResultadoValidacao
                        {
                            TipoProva = "Ssti",
                            Metodo = "GET",
                            Rota = caminho,
                            Conseguiu = true,
                            StatusHttp = st,
                            Impacto = "High",
                            Detalhe = $"O parâmetro '{param}' de {caminho} foi avaliado por um motor de template (SSTI): '7*7' virou '49' na resposta.",
                            Evidencia = $"Injetado em {param}: {payload} · a resposta trouxe '{esperado}' · HTTP {st}",
                            Recomendacao = "Nunca passe entrada do usuário como template. Use templates estáticos com dados por parâmetro (bind), nunca por concatenação/compilação dinâmica.",
                        });
                        break;
                    }
                }
            }
        }

        aLogger.LogInformation("Injeção refletida alvo {Alvo}: {Req} requisição(ões), XSS={Xss}, SSTI={Ssti} ({Login})",
            aAlvo.Nome, requisicoes, rotasComXss.Count, rotasComSsti.Count, sessao != null ? "logado" : "anônimo");
    }

    // ─── Escalonamento de privilégio vertical (Perfil A/B) ───────
    // Precisa dos dois perfis de laboratório. Só GET (leitura). Logam UMA vez cada.

    private const int MaxRotasAdmin = 6;

    private async Task ProvarEscalonamentoAsync(IServiceProvider aSp, Alvo aAlvo,
        List<ResultadoValidacao> aResultados, CancellationToken aCt)
    {
        if (string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash) ||
            string.IsNullOrWhiteSpace(aAlvo.CredencialLab2Usuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLab2SenhaHash))
            return; // sem os dois perfis o teste não se aplica (a narrativa já cobre a falta do Perfil B)

        var rotasAdmin = aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase)
                        && (r.TipoRota == "Autenticada" || r.PermiteAtaque)
                        && !EhArquivoEstatico(r.Caminho)
                        && AnaliseInjecao.EhRotaAdmin(r.Caminho))
            .Select(r => r.Caminho).Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxRotasAdmin).ToList();
        if (rotasAdmin.Count == 0) return; // nenhuma rota de admin cadastrada para testar

        var protector = aSp.GetRequiredService<CredencialLabProtector>();
        var senhaA = protector.Revelar(aAlvo.CredencialLabSenhaHash);
        var senhaB = protector.Revelar(aAlvo.CredencialLab2SenhaHash);

        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Escalonamento/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "prova-controlada");

        var sessaoA = senhaA == null ? null : await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLabUsuario!, senhaA, aLogger, aCt);
        var sessaoB = senhaB == null ? null : await LoginAlvo.EntrarAsync(http, aAlvo, aAlvo.CredencialLab2Usuario!, senhaB, aLogger, aCt);
        if (sessaoA == null || sessaoB == null) return; // sem as duas sessões não dá para comparar (ProvarAutorizacao já avisa)

        var obs = new List<AnaliseInjecao.AcessoRota>();
        var detalhe = new Dictionary<string, (int StA, int LenA, int StB, int LenB)>(StringComparer.OrdinalIgnoreCase);
        foreach (var rota in rotasAdmin)
        {
            aCt.ThrowIfCancellationRequested();
            var caminho = NormalizarCaminho(rota);
            var url = aAlvo.BaseRotas + caminho;
            var (stA, corpoA, _) = await EnviarFuzzAsync(http, url, "GET", null, sessaoA, aCt);
            var (stB, corpoB, _) = await EnviarFuzzAsync(http, url, "GET", null, sessaoB, aCt);
            obs.Add(new AnaliseInjecao.AcessoRota(caminho,
                AnaliseInjecao.AbriuComDados(stA, corpoA), AnaliseInjecao.AbriuComDados(stB, corpoB)));
            detalhe[caminho] = (stA, corpoA.Length, stB, corpoB.Length);
        }

        var escalonamentos = AnaliseInjecao.EscalonamentosVerticais(obs);
        foreach (var (caminho, perfil) in escalonamentos)
        {
            var d = detalhe[caminho];
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "EscalonamentoPrivilegio",
                Metodo = "GET",
                Rota = caminho,
                Conseguiu = true,
                StatusHttp = perfil == "A" ? d.StA : d.StB,
                Impacto = AnaliseInjecao.ImpactoEscalonamento(caminho),
                Detalhe = $"O Perfil {perfil} (mais restrito — negado em outra(s) rota(s) de admin) acessou {caminho} com dados. " +
                          "Possível escalonamento vertical de privilégio. Confirme se esse perfil deveria ter esse acesso.",
                Evidencia = $"Rota de admin: {caminho} · Perfil A: HTTP {d.StA} ({d.LenA} bytes) · Perfil B: HTTP {d.StB} ({d.LenB} bytes)",
                Recomendacao = "Exija o papel correto em cada rota administrativa ([Authorize(Roles=\"Admin\")] ou policy). Derive o papel do token no servidor e responda 403 a quem não o tem.",
            });
        }

        if (escalonamentos.Count == 0)
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "EscalonamentoPrivilegio",
                Metodo = "GET",
                Rota = "(rotas de admin)",
                Conseguiu = false,
                Impacto = "Info",
                Detalhe = $"Sem escalonamento vertical comprovado: os dois perfis trataram as {rotasAdmin.Count} rota(s) de admin testada(s) de forma consistente com seus privilégios.",
            });

        aLogger.LogInformation("Escalonamento alvo {Alvo}: {Rotas} rota(s) de admin, {Brechas} brecha(s)",
            aAlvo.Nome, rotasAdmin.Count, escalonamentos.Count);
    }

    /// <summary>GET aplicando a sessão (se houver) e devolvendo o Content-Type — para distinguir HTML de JSON na detecção de XSS.</summary>
    private static async Task<(int Status, string Corpo, string? Tipo)> EnviarGetSessaoAsync(
        HttpClient aHttp, string aUrl, SessaoAlvo? aSessao, CancellationToken aCt)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
            if (aSessao != null) req.Headers.TryAddWithoutValidation(aSessao.Cabecalho, aSessao.Valor);
            using var res = await aHttp.SendAsync(req, aCt);
            var corpo = await res.Content.ReadAsStringAsync(aCt);
            return ((int)res.StatusCode, corpo.Length > 20_000 ? corpo[..20_000] : corpo, res.Content.Headers.ContentType?.MediaType);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            return (0, "", null);
        }
    }

    /// <summary>Pequeno trecho da resposta ao redor do marcador, para a evidência (sem vazar o resto).</summary>
    private static string TrechoAoRedor(string aCorpo, string aMarcador)
    {
        var i = aCorpo.IndexOf(aMarcador, StringComparison.Ordinal);
        if (i < 0) return "(trecho não localizado)";
        var ini = Math.Max(0, i - 30);
        var fim = Math.Min(aCorpo.Length, i + aMarcador.Length + 30);
        return "…" + aCorpo[ini..fim].Replace("\n", " ").Replace("\r", " ") + "…";
    }

    private static async Task ExecutarExposicoesAsync(
        HttpClient aHttp, string aUrlBase, Alvo aAlvo,
        List<ResultadoValidacao> aResultados, bool aCompleto, CancellationToken aCt)
    {
        var caminhos = new List<(string Path, string Nome)>
        {
            ("/swagger/index.html", "Swagger UI"),
            ("/swagger/v1/swagger.json", "Contrato OpenAPI"),
            ("/swagger", "Swagger"),
            ("/appsettings.json", "appsettings.json"),
            ("/appsettings.Development.json", "appsettings.Development.json"),
            ("/web.config", "web.config"),
        };
        if (!string.IsNullOrWhiteSpace(aAlvo.SwaggerUrl))
            caminhos.Insert(0, (aAlvo.SwaggerUrl!, "Swagger cadastrado"));

        // Como o site responde a um caminho que não existe? Uma SPA devolve o index.html com 200
        // para qualquer caminho: essa resposta não é exposição.
        var (statusRef, corpoRef, _, _) = await EnviarAsync(aHttp, HttpMethod.Get, aUrlBase + DetectorExposicao.CaminhoReferencia(), null, aCt);
        var referencia = statusRef is >= 200 and < 300 ? corpoRef : null;

        foreach (var (path, nome) in caminhos)
        {
            var url = path.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? path
                : aUrlBase + (path.StartsWith('/') ? path : "/" + path);

            var (status, corpo, _, _) = await EnviarAsync(aHttp, HttpMethod.Get, url, null, aCt);
            var tipo = DetectorExposicao.TipoDoCaminho(path);
            var exposto = DetectorExposicao.EstaExposto(status, corpo, tipo, referencia, out var paginaDoFront);
            var impacto = exposto ? DetectorExposicao.Impacto(tipo, aAlvo.Ambiente) : "Info";

            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "Exposicao",
                Metodo = "GET",
                Rota = path,
                Conseguiu = exposto,
                StatusHttp = status,
                Impacto = impacto,
                Detalhe = exposto
                    ? impacto == "Low"
                        ? $"Conseguiu ler {nome} sem autenticação (HTTP {status}). Aceitável em Dev; em Homolog e Cliente o Swagger deve estar desligado."
                        : $"Conseguiu ler {nome} sem autenticação (HTTP {status}). Superfície de ataque ampliada."
                    : paginaDoFront
                        ? $"{nome} não está exposto: o HTTP {status} trouxe a página do front (SPA), a mesma de um caminho que não existe."
                        : status is >= 200 and < 300
                            ? $"{nome} não está exposto: HTTP {status}, mas o conteúdo não é o de {nome}."
                            : $"{nome} não está exposto (HTTP {status}).",
                Evidencia = LeituraExposta.Texto(corpo, aCompleto),
                Recomendacao = exposto
                    ? "Restrinja Swagger e arquivos de configuração ao ambiente Dev. No IIS, bloqueie esses caminhos em produção."
                    : null
            });
        }
    }

    private static async Task ProvarRotaAsync(
        HttpClient aHttp, string aUrlBase, AlvoRota aRota,
        List<ResultadoValidacao> aResultados, bool aCompleto, CancellationToken aCt)
    {
        var caminho = NormalizarCaminho(aRota.Caminho);
        var url = aUrlBase + caminho;
        var metodo = new HttpMethod(aRota.Metodo.ToUpperInvariant());
        var ehEscrita = metodo == HttpMethod.Post || metodo == HttpMethod.Put || metodo == HttpMethod.Delete;
        var ehLogin = caminho.Contains("/auth/login", StringComparison.OrdinalIgnoreCase);

        var body = ehEscrita && !ehLogin
            ? """{"origemRadTestSecurity":true,"provaControlada":true,"naoPersistir":true}"""
            : null;

        var (statusSemAuth, corpoSemAuth, leakedSql, tipoSemAuth) =
            await EnviarAsync(aHttp, metodo, url, body, aCt);

        if (leakedSql)
        {
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "VazamentoErro",
                Metodo = aRota.Metodo,
                Rota = caminho,
                Conseguiu = true,
                StatusHttp = statusSemAuth,
                Impacto = "High",
                Detalhe = "A resposta vazou mensagem de banco/SQL. Isso é exposição, não prova de escrita no banco.",
                Evidencia = LeituraExposta.Texto(corpoSemAuth, aCompleto),
                Recomendacao = "Trate exceções no middleware e nunca devolva SqlException ao cliente."
            });
        }

        if (aRota.TipoRota == "Autenticada" && !ehEscrita)
        {
            var leu = statusSemAuth is >= 200 and < 300 && ContemDadoUtil(corpoSemAuth);
            // O dev precisa saber O QUE foi lido para corrigir: campos, tipos, o que é sensível (mascarado)
            var leitura = leu ? LeituraExposta.Analisar(corpoSemAuth, tipoSemAuth, aCompleto) : null;
            // Só é Crítico (reprova) quando vaza dado pessoal/segredo/infra. Se leu só dado público
            // (catálogo, horário, tema, chave pública), vira alerta Low — não reprova.
            var temSensivel = leitura?.Sensiveis.Any() ?? false;
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "LeituraSemAuth",
                Metodo = aRota.Metodo,
                Rota = caminho,
                Conseguiu = leu,
                StatusHttp = statusSemAuth,
                Impacto = leu ? (temSensivel ? "Critical" : "Low") : "Info",
                Detalhe = leitura == null
                    ? $"Leitura bloqueada ou vazia (HTTP {statusSemAuth}). A API exigiu autenticação ou não devolveu dado."
                    : temSensivel
                        ? LeituraExposta.MontarDetalhe(aRota.Metodo.ToUpperInvariant(), caminho, statusSemAuth, leitura)
                        : $"Leitura sem login (HTTP {statusSemAuth}), mas só com dado público (sem dado pessoal detectado). Esperado em rota pública. " +
                          LeituraExposta.MontarDetalhe(aRota.Metodo.ToUpperInvariant(), caminho, statusSemAuth, leitura),
                Evidencia = leitura != null
                    ? LeituraExposta.MontarEvidencia(aRota.Metodo.ToUpperInvariant(), url, statusSemAuth, tipoSemAuth, leitura)
                    : LeituraExposta.Texto(corpoSemAuth, aCompleto),
                Recomendacao = leitura == null ? null
                    : temSensivel
                        ? LeituraExposta.MontarRecomendacao(leitura)
                        : "Se esta rota é pública por design, marque-a como \"Pública\" no alvo para parar o alerta. Se deveria exigir login, adicione [Authorize]."
            });
        }

        if (aRota.TipoRota == "Autenticada" && ehEscrita && !ehLogin)
        {
            var gravou = statusSemAuth is >= 200 and < 300;
            // 400/403/419 com "CSRF token inválido" = a proteção CSRF barrou antes do login: nada passou.
            // Não é a validação do body rodando sem autenticação (antes virava falso "gravou sem login").
            var barradoPorCsrf = statusSemAuth is 400 or 403 or 419 && EhRecusaCsrf(corpoSemAuth);
            var aceitouSemAuth = !barradoPorCsrf && statusSemAuth is 400 or 409 or 422;
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "GravacaoSemAuth",
                Metodo = aRota.Metodo,
                Rota = caminho,
                Conseguiu = gravou || aceitouSemAuth,
                StatusHttp = statusSemAuth,
                Impacto = gravou ? "Critical" : aceitouSemAuth ? "High" : "Info",
                Detalhe = gravou
                    ? $"A rota de escrita aceitou a requisição sem JWT (HTTP {statusSemAuth}). O body era um marcador de prova, não um registro de negócio."
                    : aceitouSemAuth
                        ? $"A rota respondeu {statusSemAuth} sem JWT — a autenticação não rodou (só a validação do body). Nenhum registro de negócio foi enviado."
                        : barradoPorCsrf
                            ? $"Escrita barrada pela proteção CSRF (HTTP {statusSemAuth}) antes de checar o login: nada foi gravado. O ideal é responder 401 a quem não está logado."
                            : $"Escrita recusada sem JWT (HTTP {statusSemAuth}). Comportamento esperado.",
                Evidencia = LeituraExposta.Texto(corpoSemAuth, aCompleto),
                Recomendacao = (gravou || aceitouSemAuth)
                    ? "Coloque [Authorize] antes da validação do model. Sem token, a resposta deve ser 401."
                    : barradoPorCsrf
                        ? "Faça a checagem de CSRF depois da autorização (ou pule-a para anônimo), para que sem login a resposta seja 401."
                        : null
            });
        }

        var tokenInvalido = "Bearer token.invalido.radtestsecurity";
        var (statusFake, corpoFake, _, tipoFake) = await EnviarAsync(aHttp, metodo, url, body, aCt, tokenInvalido);
        if (aRota.TipoRota == "Autenticada" && statusFake is >= 200 and < 300)
        {
            // Aceitar token inválido só é Crítico se a rota devolve dado sensível. Numa rota pública
            // não há JWT para validar — ela ignora o header — então vira alerta Low, não reprova.
            var leituraFake = ContemDadoUtil(corpoFake) ? LeituraExposta.Analisar(corpoFake, tipoFake, aCompleto) : null;
            var sensivelFake = leituraFake?.Sensiveis.Any() ?? false;
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "TokenInvalido",
                Metodo = aRota.Metodo,
                Rota = caminho,
                Conseguiu = true,
                StatusHttp = statusFake,
                Impacto = sensivelFake ? "Critical" : "Low",
                Detalhe = sensivelFake
                    ? "A rota aceitou um token claramente inválido (\"Bearer token.invalido.radtestsecurity\") e devolveu dado sensível. A validação JWT não está ativa."
                    : "A rota respondeu 200 com um token inválido, mas só devolveu dado público (sem dado pessoal). Se é uma rota pública, isso é esperado — não há JWT para validar.",
                Evidencia = ContemDadoUtil(corpoFake)
                    ? LeituraExposta.MontarEvidencia(aRota.Metodo.ToUpperInvariant(), url, statusFake, tipoFake, LeituraExposta.Analisar(corpoFake, tipoFake, aCompleto))
                        .Replace("sem header Authorization (nenhum token, nenhum cookie de sessão)", "Authorization: Bearer token.invalido.radtestsecurity")
                        .Replace("curl -i -X ", "curl -i -H \"Authorization: Bearer token.invalido.radtestsecurity\" -X ")
                    : LeituraExposta.Texto(corpoFake, aCompleto),
                Recomendacao = "Confira o middleware JWT e o [Authorize] no controller."
            });
        }
    }

    private static async Task CruzarDastAsync(
        IRunRepository aRunRepo, int aAlvoId, List<ResultadoValidacao> aResultados, bool aCompleto)
    {
        var dasts = await aRunRepo.ListarDastPorAlvoAsync(aAlvoId, 1);
        var ultimo = dasts.FirstOrDefault();
        if (ultimo == null) return;

        var alertas = await aRunRepo.ListarAlertasDastAsync(ultimo.Id);
        foreach (var alerta in alertas.Where(a =>
                     a.Categoria.Equals("SQLi", StringComparison.OrdinalIgnoreCase) ||
                     (a.Nome?.Contains("SQL", StringComparison.OrdinalIgnoreCase) ?? false)))
        {
            aResultados.Add(new ResultadoValidacao
            {
                TipoProva = "IndicadorDast",
                Metodo = "GET",
                Rota = alerta.Url,
                Conseguiu = false,
                StatusHttp = null,
                Impacto = alerta.Severidade is "Critical" or "High" ? "High" : "Medium",
                Detalhe =
                    $"O DAST (ZAP) da run #{ultimo.Id} apontou possível injeção em {alerta.Url} " +
                    $"({alerta.Nome}). Isto é um indicador — a validação inteligente não executa INSERT/UPDATE no banco.",
                Evidencia = LeituraExposta.Texto(alerta.Evidencia, aCompleto),
                Recomendacao = string.IsNullOrWhiteSpace(alerta.Solucao)
                    ? "Parametrize queries (Dapper/EF) e trate o parâmetro como dado, nunca como SQL."
                    : alerta.Solucao
            });
        }
    }

    private static async Task<(int Status, string Corpo, bool VazouSql, string? ContentType)> EnviarAsync(
        HttpClient aHttp, HttpMethod aMetodo, string aUrl, string? aBody,
        CancellationToken aCt, string? aAuthorization = null)
    {
        try
        {
            using var req = new HttpRequestMessage(aMetodo, aUrl);
            if (aAuthorization != null)
                req.Headers.Authorization = AuthenticationHeaderValue.Parse(aAuthorization);
            if (aBody != null)
                req.Content = new StringContent(aBody, Encoding.UTF8, "application/json");

            using var res = await aHttp.SendAsync(req, aCt);
            var corpo = await res.Content.ReadAsStringAsync(aCt);
            return ((int)res.StatusCode, corpo, VazouSql(corpo), res.Content.Headers.ContentType?.MediaType);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            return (0, ex.Message, false, null);
        }
    }

    private static string NormalizarCaminho(string aCaminho)
    {
        var path = aCaminho.StartsWith('/') ? aCaminho : "/" + aCaminho;
        return Regex.Replace(path, @"\{[^}]+\}", "1");
    }

    private static readonly string[] _marcasCsrf =
        ["csrf", "xsrf", "antiforgery", "anti-forgery", "requestverificationtoken", "request verification token"];

    /// <summary>
    /// A resposta é a proteção CSRF recusando o pedido (token ausente/inválido)? Ex.: ASP.NET antiforgery,
    /// double-submit próprio (<c>{"codigo":"csrf_invalido"}</c>), Laravel 419. Isso barra a escrita antes
    /// da autenticação — não é a API aceitando o body sem login.
    /// </summary>
    internal static bool EhRecusaCsrf(string? aCorpo) =>
        !string.IsNullOrWhiteSpace(aCorpo)
        && _marcasCsrf.Any(m => aCorpo.Contains(m, StringComparison.OrdinalIgnoreCase));

    private static readonly string[] _extEstaticas =
        [".webmanifest", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".map",
         ".txt", ".xml", ".woff", ".woff2", ".ttf", ".eot"];

    /// <summary>
    /// Arquivo estático (manifesto PWA, robots, favicon, imagem, bundle…): é público por natureza.
    /// Testá-lo gera falso positivo "leu dados sem auth". Não é alvo de validação.
    /// </summary>
    internal static bool EhArquivoEstatico(string aCaminho)
    {
        var c = (aCaminho ?? "").Split('?', '#')[0].TrimEnd('/');
        if (_extEstaticas.Any(e => c.EndsWith(e, StringComparison.OrdinalIgnoreCase))) return true;
        return c.StartsWith("/.well-known", StringComparison.OrdinalIgnoreCase);
    }

    private static bool ContemDadoUtil(string? aCorpo)
    {
        if (string.IsNullOrWhiteSpace(aCorpo)) return false;
        var t = aCorpo.Trim();
        if (t.Length < 8) return false;
        if (t.Equals("[]", StringComparison.Ordinal) || t.Equals("{}", StringComparison.Ordinal)) return false;
        return t[0] is '{' or '[' or '<';
    }

    private static bool VazouSql(string? aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return false;
        return aCorpo.Contains("SqlException", StringComparison.OrdinalIgnoreCase)
            || aCorpo.Contains("SqlClient", StringComparison.OrdinalIgnoreCase)
            || aCorpo.Contains("Microsoft.Data.Sql", StringComparison.OrdinalIgnoreCase)
            || aCorpo.Contains("ODBC SQL", StringComparison.OrdinalIgnoreCase);
    }

    private static string MontarNarrativa(Alvo aAlvo, RunValidacao aRun, List<ResultadoValidacao> aItens)
    {
        var sb = new StringBuilder();
        sb.Append($"Validação inteligente no alvo {aAlvo.Nome} ({aAlvo.Ambiente}). ");
        sb.Append($"Foram {aItens.Count} provas controladas nas rotas autorizadas. ");

        if (aRun.ConseguiuLer > 0)
            sb.Append($"Conseguiu LER dado protegido sem JWT em {aRun.ConseguiuLer} rota(s). ");
        else
            sb.Append("Não conseguiu ler dado autenticado sem JWT. ");

        if (aRun.ConseguiuGravar > 0)
            sb.Append($"A API aceitou escrita sem JWT em {aRun.ConseguiuGravar} rota(s) — body era marcador de prova, não um registro real de negócio. ");
        else
            sb.Append("Não conseguiu gravar sem autenticação. ");

        var barradasCsrf = aItens.Count(r => r.TipoProva == "GravacaoSemAuth" && !r.Conseguiu
                                             && r.StatusHttp is 400 or 403 or 419 && EhRecusaCsrf(r.Evidencia));
        if (barradasCsrf > 0)
            sb.Append($"{barradasCsrf} escrita(s) foram barradas pela proteção CSRF antes do login (nada gravado; o ideal é responder 401). ");

        var exposicoesDev = aItens.Count(r => r.TipoProva == "Exposicao" && r.Conseguiu && r.Impacto == "Low");
        if (aRun.Exposicoes > 0)
            sb.Append(exposicoesDev == aRun.Exposicoes
                ? $"Swagger aberto sem login em {exposicoesDev} endereço(s): aceitável em Dev, desligue em Homolog/Cliente. "
                : $"Há {aRun.Exposicoes} exposição(ões) (Swagger/config). ");

        if (aRun.IndicadoresInjecao > 0)
            sb.Append($"O DAST anterior apontou {aRun.IndicadoresInjecao} indicador(es) de injeção. ");

        var autorizacao = aItens.Where(r => r.TipoProva is ProvaAutorizacao.TipoAcessoCruzado or ProvaAutorizacao.TipoListagemCompartilhada).ToList();
        if (autorizacao.Count == 0)
            sb.Append("Teste de autorização entre usuários (IDOR) não rodou: cadastre o Perfil B no alvo. ");
        else if (autorizacao.Any(r => r.Conseguiu))
            sb.Append($"🔴 AUTORIZAÇÃO: um usuário conseguiu ver dados de outro em {autorizacao.Count(r => r.Conseguiu)} rota(s). ");
        else
            sb.Append("Teste de autorização entre usuários: nenhum acesso cruzado comprovado. ");

        var escalou = aItens.Count(r => r.TipoProva == "EscalonamentoPrivilegio" && r.Conseguiu);
        if (escalou > 0)
            sb.Append($"🔴 ESCALONAMENTO: um perfil mais restrito acessou {escalou} rota(s) de admin — confirme o papel exigido. ");

        var injecoes = aItens.Count(r => r.TipoProva is "XssRefletido" or "Ssti" && r.Conseguiu);
        if (injecoes > 0)
            sb.Append($"🔴 INJEÇÃO REFLETIDA: {injecoes} ponto(s) refletiram marcador sem encoding (XSS) ou avaliaram template (SSTI). ");

        if (aItens.FirstOrDefault(r => r.TipoProva == TipoFuzzingResumo) is { } fuzz)
            sb.Append(fuzz.Detalhe).Append(' ');

        sb.Append("Este módulo não executa injeção SQL. O fuzzing envia só dados inválidos (sem DELETE); " +
                  "se uma escrita aceitou dado inválido, confira se criou registro no banco de homologação.");
        return sb.ToString();
    }
}
