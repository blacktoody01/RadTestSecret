using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>
/// Integração opcional com o Semgrep (SAST com milhares de regras da comunidade).
/// Liga em appsettings: "Sast": { "Semgrep": { "Habilitado": true, "Executavel": "semgrep", "Configs": ["p/csharp", ...] } }.
/// Instalação: pip install semgrep (ou o binário oficial). As regras "p/..." são baixadas do registro do Semgrep;
/// o código NÃO é enviado (métricas desligadas).
/// </summary>
public static class Semgrep
{
    public static readonly string[] ConfigsPadrao = ["p/csharp", "p/typescript", "p/react", "p/secrets", "p/owasp-top-ten"];

    public static async Task<(List<AchadoArquivo> Achados, string? Erro)> RodarAsync(
        string aExecutavel, string aPasta, IReadOnlyList<string> aConfigs, TimeSpan aTimeout, CancellationToken aCt)
    {
        var psi = new ProcessStartInfo(aExecutavel)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var a in new[] { "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
                                  "--timeout", "30", "--max-target-bytes", "2000000" })
            psi.ArgumentList.Add(a);
        foreach (var c in aConfigs) { psi.ArgumentList.Add("--config"); psi.ArgumentList.Add(c); }
        foreach (var ex in new[] { "node_modules", "bin", "obj", "dist", "wwwroot/lib", "tests", "*.min.js" })
        { psi.ArgumentList.Add("--exclude"); psi.ArgumentList.Add(ex); }
        psi.ArgumentList.Add(aPasta);
        psi.Environment["SEMGREP_SEND_METRICS"] = "off";
        psi.Environment["PYTHONIOENCODING"] = "utf-8";

        try
        {
            using var proc = Process.Start(psi);
            if (proc == null) return ([], "Não consegui iniciar o Semgrep.");
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(aCt);
            limite.CancelAfter(aTimeout);

            var saida = proc.StandardOutput.ReadToEndAsync(limite.Token);
            var erro = proc.StandardError.ReadToEndAsync(limite.Token);
            try
            {
                await proc.WaitForExitAsync(limite.Token);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* já saiu */ }
                aCt.ThrowIfCancellationRequested();
                return ([], $"O Semgrep passou de {aTimeout.TotalMinutes:0} min e foi interrompido.");
            }

            var json = await saida;
            var stderr = await erro;
            if (proc.ExitCode >= 2 && string.IsNullOrWhiteSpace(json))
                return ([], $"Semgrep terminou com código {proc.ExitCode}: {Mascara.Truncar(stderr.Trim(), 300)}");
            return (Interpretar(json, aPasta), null);
        }
        catch (Win32Exception)
        {
            return ([], $"Semgrep não encontrado ('{aExecutavel}'). Instale com 'pip install semgrep' ou ajuste Sast:Semgrep:Executavel.");
        }
    }

    public static List<AchadoArquivo> Interpretar(string aJson, string aPasta)
    {
        var achados = new List<AchadoArquivo>();
        if (string.IsNullOrWhiteSpace(aJson)) return achados;
        var raiz = JsonNode.Parse(aJson);
        foreach (var r in raiz?["results"] as JsonArray ?? [])
        {
            if (r == null) continue;
            var checkId = r["check_id"]?.GetValue<string>() ?? "semgrep";
            var caminho = r["path"]?.GetValue<string>() ?? "";
            var linha = r["start"]?["line"]?.GetValue<int>() ?? 0;
            var extra = r["extra"];
            var mensagem = extra?["message"]?.GetValue<string>() ?? checkId;
            var sev = extra?["severity"]?.GetValue<string>()?.ToUpperInvariant();
            var confianca = extra?["metadata"]?["confidence"]?.GetValue<string>()?.ToUpperInvariant();
            var trecho = extra?["lines"]?.GetValue<string>();
            var cwe = (extra?["metadata"]?["cwe"] as JsonArray)?.FirstOrDefault()?.GetValue<string>()
                      ?? extra?["metadata"]?["cwe"]?.ToString();
            var refs = (extra?["metadata"]?["references"] as JsonArray)?.FirstOrDefault()?.GetValue<string>();

            var severidade = sev switch
            {
                "ERROR" or "CRITICAL" or "HIGH" => confianca == "LOW" ? "Medium" : "High",
                "WARNING" or "MEDIUM" => confianca == "LOW" ? "Low" : "Medium",
                _ => "Low",
            };

            if (Path.IsPathRooted(caminho))
                caminho = Path.GetRelativePath(aPasta, caminho);
            caminho = caminho.Replace('\\', '/');

            var nomeRegra = checkId[(checkId.LastIndexOf('.') + 1)..];
            achados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = Cortar("SG-" + nomeRegra, 32),
                Titulo = Mascara.Truncar(PrimeiraFrase(mensagem), 250),
                Local = $"{caminho}:{linha}",
                Severidade = severidade,
                Evidencia = trecho is { Length: > 0 } and not "requires login"
                    ? Mascara.Truncar(trecho.Trim(), 400)
                    : null,
                PorQue = Mascara.Truncar(mensagem + (cwe != null ? $" ({cwe})" : ""), 1000),
                ComoCorrigir = Mascara.Truncar($"Regra Semgrep {checkId}." + (refs != null ? $" Referência: {refs}" : ""), 1000),
            });
        }
        return achados;
    }

    private static string Cortar(string a, int n) => a.Length <= n ? a : a[..n];

    private static string PrimeiraFrase(string aTexto)
    {
        var t = aTexto.Replace('\n', ' ').Trim();
        var i = t.IndexOf(". ", StringComparison.Ordinal);
        return i > 20 ? t[..(i + 1)] : t;
    }
}
