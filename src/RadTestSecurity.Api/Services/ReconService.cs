using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Recon;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

public class IniciarReconForm
{
    public int AlvoId { get; set; }
    public string Profundidade { get; set; } = ProfundidadeRecon.Padrao;
    public bool ConfirmacaoExplicita { get; set; }
}

public interface IReconService
{
    Task<int> IniciarAsync(IniciarReconForm aForm, int aUsuarioId, string? aPapel);
    Task<RunRecon?> BuscarAsync(int aId);
    Task<List<RunRecon>> ListarPorAlvoAsync(int aAlvoId);
    Task<bool> CancelarAsync(int aId, int aUsuarioId);
    Task ExecutarAsync(int aRunId, CancellationToken aCt);
}

public class ReconService(
    IReconRepository aRepo,
    IAlvoRepository aAlvoRepo,
    IAuditRepository aAuditRepo,
    IJobQueue aFila) : IReconService
{
    public async Task<int> IniciarAsync(IniciarReconForm aForm, int aUsuarioId, string? aPapel)
    {
        if (!aForm.ConfirmacaoExplicita)
            throw new InvalidOperationException("Confirmação obrigatória: o recon faz consultas de rede contra o alvo.");
        if (!ProfundidadeRecon.Todas.Contains(aForm.Profundidade))
            throw new InvalidOperationException($"Profundidade inválida: {aForm.Profundidade}.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aForm.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aForm.AlvoId} não encontrado.");
        if (UrlAlvoBase(alvo) == null)
            throw new InvalidOperationException("O alvo precisa de URL http/https válida para o recon.");

        var runId = await aRepo.CriarAsync(new RunRecon
        {
            AlvoId = alvo.Id,
            Profundidade = aForm.Profundidade,
            IniciadoPorId = aUsuarioId,
        });

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId, Acao = "IniciarRecon", AlvoId = alvo.Id, AlvoNome = alvo.Nome,
            RunId = runId, RunTipo = "Recon", Detalhes = $"Profundidade: {aForm.Profundidade}",
        });

        await aFila.EnfileirarAsync(TipoJob.Recon, alvo.Id, runId, null, 5, CancellationToken.None);
        return runId;
    }

    /// <summary>Extrai host e base do alvo. Null se a URL não for http/https.</summary>
    internal static (string Host, string Base)? UrlAlvoBase(Alvo aAlvo)
    {
        var normalizada = UrlAlvo.Normalizar(aAlvo.UrlBase);
        if (!Uri.TryCreate(normalizada, UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme != "http" && uri.Scheme != "https") return null;
        return (uri.Host, uri.GetLeftPart(UriPartial.Authority));
    }

    public Task<RunRecon?> BuscarAsync(int aId) => aRepo.BuscarAsync(aId);

    public Task<List<RunRecon>> ListarPorAlvoAsync(int aAlvoId) => aRepo.ListarPorAlvoAsync(aAlvoId);

    public async Task<bool> CancelarAsync(int aId, int aUsuarioId)
    {
        var ok = await aRepo.CancelarAsync(aId);
        if (ok)
            await aAuditRepo.RegistrarAsync(new AuditLog
            {
                UsuarioId = aUsuarioId, Acao = "CancelarRecon", RunId = aId, RunTipo = "Recon",
            });
        return ok;
    }

    // ─── Execução ───────────────────────────────────────────────

    public async Task ExecutarAsync(int aRunId, CancellationToken aCt)
    {
        var run = await aRepo.BuscarAsync(aRunId);
        if (run == null || run.Status is not ("Aguardando" or "Rodando")) return;

        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId)
            ?? throw new InvalidOperationException("Alvo não encontrado.");
        var baseUrl = UrlAlvoBase(alvo)
            ?? throw new InvalidOperationException("URL do alvo inválida para recon.");
        var host = baseUrl.Host;
        var dominio = DominioBase(host);
        var portaAlvo = PortaDoAlvo(baseUrl.Base);
        // localhost, IP e nome de uma só parte não têm domínio público: SPF/DMARC/CT/subdomínios não se aplicam
        // (e consultar DoH/crt.sh com nome interno vazaria o nome para fora).
        var temDominio = dominio.Contains('.') && !System.Net.IPAddress.TryParse(host, out _);
        var itens = new List<ReconItem>();

        await aRepo.AtualizarProgressoAsync(aRunId, 5, "Rodando");

        // 1) DNS e resolução
        var ip = await ConsultasRede.IpAsync(host);
        itens.Add(new ReconItem
        {
            Tipo = "Dns", Chave = "A|" + host, Valor = ip ?? "sem registro A",
            Severidade = ip == null ? "High" : "Info",
            Detalhe = ip == null ? "O host não resolve por IPv4." : null,
        });
        if (ip != null && IpPrivado(ip))
            itens.Add(new ReconItem
            {
                Tipo = "Dns", Chave = "IP_PRIVADO|" + host, Valor = ip, Severidade = "Low",
                Detalhe = "O registro aponta para faixa privada: provável ambiente interno ou túnel.",
            });

        await aRepo.AtualizarProgressoAsync(aRunId, 15, "Rodando");

        // 2) E-mail: SPF e DMARC
        var txt = temDominio ? await ConsultasRede.DnsAsync(dominio, "TXT") : [];
        var spf = !temDominio ? "v=spf1" /* n/a: sem domínio público */ : txt.FirstOrDefault(t => t.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase));
        if (spf == null)
            itens.Add(new ReconItem
            {
                Tipo = "Dns", Chave = "SPF_AUSENTE|" + dominio, Severidade = "Medium",
                Detalhe = "Sem SPF: qualquer servidor pode enviar e-mail em nome do domínio.",
                Evidencia = $"TXT de {dominio} sem v=spf1",
            });
        else if (spf.Contains("+all", StringComparison.OrdinalIgnoreCase))
            itens.Add(new ReconItem
            {
                Tipo = "Dns", Chave = "SPF_PERMISSIVO|" + dominio, Valor = spf, Severidade = "Medium",
                Detalhe = "+all aceita qualquer remetente.",
            });

        var dmarc = temDominio ? await ConsultasRede.DnsAsync("_dmarc." + dominio, "TXT") : [];
        var politica = !temDominio ? "v=DMARC1; p=reject" /* n/a: sem domínio público */ : dmarc.FirstOrDefault(d => d.Contains("v=DMARC1", StringComparison.OrdinalIgnoreCase));
        if (politica == null)
            itens.Add(new ReconItem
            {
                Tipo = "Dns", Chave = "DMARC_AUSENTE|" + dominio, Severidade = "Medium",
                Detalhe = "Sem DMARC: o SPF pode ser ignorado e não há relatório de abuso.",
            });
        else if (politica.Contains("p=none", StringComparison.OrdinalIgnoreCase))
            itens.Add(new ReconItem
            {
                Tipo = "Dns", Chave = "DMARC_NONE|" + dominio, Valor = politica, Severidade = "Low",
                Detalhe = "p=none só monitora: nada é rejeitado.",
            });

        await aRepo.AtualizarProgressoAsync(aRunId, 25, "Rodando");

        // 3) Certificate Transparency
        var nomesCt = temDominio ? await ConsultasRede.CertificateTransparencyAsync(dominio) : [];
        foreach (var nome in nomesCt.Take(200))
            itens.Add(new ReconItem
            {
                Tipo = "Transparencia", Chave = nome, Valor = nome, Severidade = "Info",
                Detalhe = "Nome já emitido em certificado público (Certificate Transparency).",
            });

        // 4) TLS no host principal
        var tls = await AnaliseTls.AnalisarAsync(host, portaAlvo, TimeSpan.FromSeconds(8), aCt);
        if (tls.Conectou)
        {
            if (tls.VersoesAceitas.Contains("TLS 1.0") || tls.VersoesAceitas.Contains("TLS 1.1"))
                itens.Add(new ReconItem
                {
                    Tipo = "Tls", Chave = "TLS_ANTIGO|" + host,
                    Valor = string.Join(", ", tls.VersoesAceitas), Severidade = "Medium",
                    Detalhe = "Aceita TLS 1.0/1.1, considerados obsoletos.",
                });
            if (tls.Expirado)
                itens.Add(new ReconItem
                {
                    Tipo = "Tls", Chave = "CERT_EXPIRADO|" + host, Valor = tls.ValidoAte, Severidade = "High",
                    Detalhe = "Certificado expirado.",
                });
            if (tls.AutoAssinado)
                itens.Add(new ReconItem
                {
                    Tipo = "Tls", Chave = "CERT_AUTOASSINADO|" + host, Valor = tls.Emissor, Severidade = "High",
                    Detalhe = "Certificado autoassinado: não há cadeia confiável.",
                });
            if (tls.HostIncorreto)
                itens.Add(new ReconItem
                {
                    Tipo = "Tls", Chave = "CERT_HOST|" + host, Severidade = "High",
                    Detalhe = "O certificado não cobre o host acessado.",
                });
        }

        await aRepo.AtualizarProgressoAsync(aRunId, 40, "Rodando");

        // 5) Headers, fingerprint e caminhos padrão
        var home = await ConsultasRede.GetAsync(baseUrl.Base);
        var techs = Assinaturas.Detectar(home.Headers, home.Corpo);
        foreach (var (chave, valor, tech) in techs)
            itens.Add(new ReconItem
            {
                Tipo = "Tecnologia", Chave = $"{tech}|{host}", Valor = valor, Severidade = "Info",
                Detalhe = $"Assinatura em {chave}.",
            });

        if (home.Headers.TryGetValue("access-control-allow-origin", out var acao)
            && acao.Trim() == "*" && home.Headers.ContainsKey("access-control-allow-credentials"))
            itens.Add(new ReconItem
            {
                Tipo = "Cabecalho", Chave = "CORS_WILDCARD|" + host, Valor = "ACAO: * + credenciais",
                Severidade = "Medium", Detalhe = "Origem curinga com credenciais: qualquer site lê respostas autenticadas.",
            });

        foreach (var (caminho, nome) in Assinaturas.Paineis)
        {
            if (aCt.IsCancellationRequested) break;
            var resp = await ConsultasRede.GetAsync(baseUrl.Base + caminho, TimeSpan.FromSeconds(8));
            if (resp.Status is System.Net.HttpStatusCode.OK
                or System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
            {
                var admin = caminho is "/admin" or "/administrador" or "/phpmyadmin" or "/adminer.php" or "/hangfire";
                itens.Add(new ReconItem
                {
                    Tipo = admin ? "Painel" : "ArquivoPadrao", Chave = caminho + "|" + host,
                    Valor = ((int)resp.Status).ToString(), Severidade = admin ? "Medium" : "Info",
                    Detalhe = $"{nome} respondeu {(int)resp.Status}.",
                });
            }
        }

        await aRepo.AtualizarProgressoAsync(aRunId, 60, "Rodando");

        // 6) Subdomínios (Padrao/Amplo)
        if (run.Profundidade != ProfundidadeRecon.Basico && temDominio)
        {
            var candidatos = Assinaturas.Subdominios.Select(s => $"{s}.{dominio}")
                .Concat(nomesCt.Where(n => n != host))
                .Distinct()
                .ToList();

            var trava = new SemaphoreSlim(12);
            var achados = new List<string>();
            await Task.WhenAll(candidatos.Select(async nome =>
            {
                await trava.WaitAsync(aCt);
                try
                {
                    if (await ConsultasRede.IpAsync(nome) != null) lock (achados) achados.Add(nome);
                }
                finally { trava.Release(); }
            }));

            foreach (var nome in achados.OrderBy(a => a))
                itens.Add(new ReconItem
                {
                    Tipo = "Subdominio", Chave = nome, Valor = nome, Severidade = "Info",
                    Detalhe = "Subdomínio resolvido: superfície que talvez não esteja coberta pelos testes.",
                });
        }

        await aRepo.AtualizarProgressoAsync(aRunId, 75, "Rodando");

        // 7) Portas (Padrao/Amplo)
        if (run.Profundidade != ProfundidadeRecon.Basico && ip != null)
        {
            var abertas = await ScanPortas.AbertasAsync(host,
                ScanPortas.ListaDe(run.Profundidade), 100, TimeSpan.FromMilliseconds(700), aCt);

            foreach (var porta in abertas.Where(p => p != portaAlvo))
            {
                var (servico, severidade) = PortasConhecidas.Classificar(porta);
                itens.Add(new ReconItem
                {
                    Tipo = "Porta", Chave = $"PORTA|{host}|{porta}", Valor = porta.ToString(),
                    Severidade = severidade, Detalhe = $"Porta {porta} aberta ({servico}).",
                });
            }
        }

        // 8) Persiste
        var total = await aRepo.AdicionarItensAsync(aRunId, itens);
        await aRepo.ConcluirAsync(aRunId, "Concluido", Narrativa(itens), total);
    }

    private static string Narrativa(List<ReconItem> aItens)
    {
        var porTipo = aItens.GroupBy(i => i.Tipo).Select(g => $"{g.Count()} {g.Key.ToLower()}").ToList();
        var graves = aItens.Count(i => i.Severidade is "Critical" or "High");
        var linhas = new List<string>
        {
            $"Recon concluído: {aItens.Count} item(ns) — {string.Join(", ", porTipo)}.",
        };
        if (graves > 0) linhas.Add($"{graves} item(ns) de severidade alta.");
        var expostas = aItens.Where(i => i.Tipo == "Porta" && i.Severidade == "High").Select(i => i.Detalhe).Take(5);
        linhas.AddRange(expostas.Select(e => $"• {e}"));
        return string.Join("\n", linhas);
    }

    private static string DominioBase(string aHost)
    {
        var partes = aHost.Split('.');
        if (partes.Length <= 2) return aHost;
        // heurística simples de sufixo composto brasileiro (com.br, net.br...)
        var doisUltimos = string.Join('.', partes[^2..]);
        return doisUltimos is "com.br" or "net.br" or "org.br" or "gov.br" or "edu.br" && partes.Length >= 3
            ? string.Join('.', partes[^3..])
            : doisUltimos;
    }

    /// <summary>Porta da URL do alvo (a explícita, ou 443/80 pelo esquema).</summary>
    private static int PortaDoAlvo(string aBase) =>
        Uri.TryCreate(aBase, UriKind.Absolute, out var uri) ? uri.Port : 80;

    private static bool IpPrivado(string aIp) =>
        aIp.StartsWith("10.") || aIp.StartsWith("192.168.") || aIp.StartsWith("127.")
        || (aIp.StartsWith("172.") && int.TryParse(aIp.Split('.')[1], out var o) && o is >= 16 and <= 31);
}
