using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>Pacote com versão exata, encontrado num manifesto do código.</summary>
public record PacoteDeclarado(string Ecossistema, string Nome, string Versao, string Manifesto);

/// <summary>
/// Análise de dependências (SCA): lê os manifestos NuGet e npm do código varrido e consulta
/// a base pública OSV.dev (que agrega GitHub Advisories, NVD etc.) atrás de vulnerabilidades conhecidas.
/// Só nome e versão dos pacotes saem da máquina — nenhum código.
/// </summary>
public static class Dependencias
{
    private const int MaxDetalhes = 200;

    // ============================================================
    // LEITURA DOS MANIFESTOS (puro, testável)
    // ============================================================

    public static bool EhManifesto(string aCaminho) => RegrasConteudo.Nome(aCaminho).ToLowerInvariant() switch
    {
        "package-lock.json" or "package.json" or "packages.lock.json" or "packages.config" or "directory.packages.props" => true,
        var n => n.EndsWith(".csproj") || n.EndsWith(".fsproj") || n.EndsWith(".vbproj"),
    };

    public static List<PacoteDeclarado> LerManifesto(string aCaminho, string aTexto)
    {
        var nome = RegrasConteudo.Nome(aCaminho).ToLowerInvariant();
        try
        {
            return nome switch
            {
                "package-lock.json" => LerPackageLock(aCaminho, aTexto),
                "packages.lock.json" => LerNugetLock(aCaminho, aTexto),
                "packages.config" => LerPackagesConfig(aCaminho, aTexto),
                "package.json" => [],
                _ => LerMsBuild(aCaminho, aTexto),
            };
        }
        catch (Exception ex) when (ex is JsonException or System.Xml.XmlException)
        {
            return [];
        }
    }

    private static bool VersaoExata(string? v) =>
        !string.IsNullOrWhiteSpace(v) && v.IndexOfAny(['$', '[', ']', '(', ')', '*', ',', '^', '~', '>', '<', ' ']) < 0;

    private static List<PacoteDeclarado> LerMsBuild(string aCaminho, string aTexto)
    {
        var doc = XDocument.Parse(aTexto);
        return doc.Descendants()
            .Where(e => e.Name.LocalName is "PackageReference" or "PackageVersion")
            .Select(e => (
                Nome: (string?)e.Attribute("Include") ?? (string?)e.Attribute("Update"),
                Versao: (string?)e.Attribute("Version") ?? e.Elements().FirstOrDefault(c => c.Name.LocalName == "Version")?.Value))
            .Where(p => !string.IsNullOrWhiteSpace(p.Nome) && VersaoExata(p.Versao))
            .Select(p => new PacoteDeclarado("NuGet", p.Nome!, p.Versao!.Trim(), aCaminho))
            .ToList();
    }

    private static List<PacoteDeclarado> LerPackagesConfig(string aCaminho, string aTexto) =>
        XDocument.Parse(aTexto).Descendants("package")
            .Select(e => ((string?)e.Attribute("id"), (string?)e.Attribute("version")))
            .Where(p => !string.IsNullOrWhiteSpace(p.Item1) && VersaoExata(p.Item2))
            .Select(p => new PacoteDeclarado("NuGet", p.Item1!, p.Item2!, aCaminho))
            .ToList();

    private static List<PacoteDeclarado> LerNugetLock(string aCaminho, string aTexto)
    {
        var lista = new List<PacoteDeclarado>();
        if (JsonNode.Parse(aTexto)?["dependencies"] is not JsonObject frameworks) return lista;
        foreach (var (_, pacotes) in frameworks)
            if (pacotes is JsonObject obj)
                foreach (var (nome, info) in obj)
                {
                    var tipo = info?["type"]?.GetValue<string>();
                    var versao = info?["resolved"]?.GetValue<string>();
                    if (tipo != "Project" && VersaoExata(versao))
                        lista.Add(new PacoteDeclarado("NuGet", nome, versao!, aCaminho));
                }
        return lista;
    }

    private static List<PacoteDeclarado> LerPackageLock(string aCaminho, string aTexto)
    {
        var lista = new List<PacoteDeclarado>();
        var raiz = JsonNode.Parse(aTexto);

        // lockfileVersion 2 e 3
        if (raiz?["packages"] is JsonObject pacotes)
        {
            foreach (var (chave, info) in pacotes)
            {
                var i = chave.LastIndexOf("node_modules/", StringComparison.Ordinal);
                if (i < 0 || info?["link"]?.GetValue<bool>() == true) continue;
                var nome = info?["name"]?.GetValue<string>() ?? chave[(i + "node_modules/".Length)..];
                var versao = info?["version"]?.GetValue<string>();
                if (VersaoExata(versao)) lista.Add(new PacoteDeclarado("npm", nome, versao!, aCaminho));
            }
            return lista;
        }

        // lockfileVersion 1
        void Percorrer(JsonObject? aDeps)
        {
            if (aDeps == null) return;
            foreach (var (nome, info) in aDeps)
            {
                var versao = info?["version"]?.GetValue<string>();
                if (VersaoExata(versao)) lista.Add(new PacoteDeclarado("npm", nome, versao!, aCaminho));
                Percorrer(info?["dependencies"] as JsonObject);
            }
        }
        Percorrer(raiz?["dependencies"] as JsonObject);
        return lista;
    }

    /// package.json sem lockfile ao lado: versões são faixas, não dá para saber o que é instalado.
    public static List<AchadoArquivo> PackageJsonSemLock(IReadOnlyCollection<string> aCaminhos)
    {
        var conjunto = aCaminhos.Select(c => c.ToLowerInvariant()).ToHashSet();
        return aCaminhos
            .Where(c => RegrasConteudo.Nome(c).Equals("package.json", StringComparison.OrdinalIgnoreCase))
            .Where(c =>
            {
                var dir = c.Contains('/') ? c[..(c.LastIndexOf('/') + 1)].ToLowerInvariant() : "";
                return !conjunto.Contains(dir + "package-lock.json") && !conjunto.Contains(dir + "yarn.lock")
                       && !conjunto.Contains(dir + "pnpm-lock.yaml");
            })
            .Select(c => new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = "DEP-SEMLOCK",
                Titulo = "package.json sem lockfile: dependências npm não foram verificadas",
                Local = c,
                Severidade = "Low",
                PorQue = "Sem package-lock.json cada instalação pode trazer versões diferentes, e não dá para saber quais têm vulnerabilidade.",
                ComoCorrigir = "Faça commit do package-lock.json (gerado pelo npm install) e use 'npm ci' no build.",
            })
            .ToList();
    }

    // ============================================================
    // CONSULTA AO OSV.dev
    // ============================================================

    public record Vulnerabilidade(string Id, string Resumo, string Severidade, IReadOnlyList<string> Aliases, IReadOnlyList<string> Corrigidas);

    public static async Task<List<AchadoArquivo>> ConsultarAsync(
        HttpClient aHttp, string aOsvUrl, IReadOnlyList<PacoteDeclarado> aPacotes, CancellationToken aCt)
    {
        var achados = new List<AchadoArquivo>();
        var unicos = aPacotes
            .GroupBy(p => (p.Ecossistema, Nome: p.Nome.ToLowerInvariant(), p.Versao))
            .Select(g => (Pacote: g.First(), Manifestos: g.Select(x => x.Manifesto).Distinct().ToList()))
            .ToList();
        if (unicos.Count == 0) return achados;

        var baseUrl = aOsvUrl.TrimEnd('/');
        var vulnsPorPacote = new List<(PacoteDeclarado Pacote, List<string> Manifestos, List<string> Ids)>();

        foreach (var lote in unicos.Chunk(500))
        {
            var corpo = new
            {
                queries = lote.Select(u => new
                {
                    package = new { name = u.Pacote.Nome, ecosystem = u.Pacote.Ecossistema },
                    version = u.Pacote.Versao,
                })
            };
            using var resp = await aHttp.PostAsJsonAsync($"{baseUrl}/v1/querybatch", corpo, aCt);
            resp.EnsureSuccessStatusCode();
            var json = JsonNode.Parse(await resp.Content.ReadAsStringAsync(aCt));
            var resultados = json?["results"] as JsonArray ?? [];
            for (var i = 0; i < lote.Length && i < resultados.Count; i++)
            {
                var ids = (resultados[i]?["vulns"] as JsonArray ?? [])
                    .Select(v => v?["id"]?.GetValue<string>())
                    .Where(id => id != null).Cast<string>().ToList();
                if (ids.Count > 0) vulnsPorPacote.Add((lote[i].Pacote, lote[i].Manifestos, ids));
            }
        }

        var idsUnicos = vulnsPorPacote.SelectMany(v => v.Ids).Distinct().Take(MaxDetalhes).ToList();
        var detalhes = new Dictionary<string, JsonNode?>();
        using var limite = new SemaphoreSlim(8);
        await Task.WhenAll(idsUnicos.Select(async id =>
        {
            await limite.WaitAsync(aCt);
            try
            {
                var texto = await aHttp.GetStringAsync($"{baseUrl}/v1/vulns/{Uri.EscapeDataString(id)}", aCt);
                lock (detalhes) detalhes[id] = JsonNode.Parse(texto);
            }
            catch (HttpRequestException) { lock (detalhes) detalhes[id] = null; }
            finally { limite.Release(); }
        }));

        foreach (var (pacote, manifestos, ids) in vulnsPorPacote)
        {
            foreach (var id in ids)
            {
                var v = Interpretar(id, detalhes.GetValueOrDefault(id), pacote.Nome);
                if (v == null) continue; // retirada pela fonte
                var cve = v.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));
                var codigo = $"DEP-{v.Id}";
                achados.Add(new AchadoArquivo
                {
                    Frente = "Codigo",
                    RegraCodigo = codigo.Length > 32 ? codigo[..32] : codigo,   // coluna NVARCHAR(32)
                    Titulo = Mascara.Truncar($"{pacote.Nome} {pacote.Versao} tem vulnerabilidade conhecida ({cve ?? v.Id})", 250),
                    Local = $"{manifestos[0]} ({pacote.Ecossistema} {pacote.Nome}@{pacote.Versao})",
                    Severidade = v.Severidade,
                    Evidencia = Mascara.Truncar(
                        $"{v.Resumo} | {string.Join(", ", new[] { v.Id }.Concat(v.Aliases))} | https://osv.dev/vulnerability/{v.Id}" +
                        (manifestos.Count > 1 ? $" | também em: {string.Join(", ", manifestos.Skip(1))}" : ""), 1000),
                    PorQue = "Biblioteca com falha pública: os detalhes (e muitas vezes o exploit) estão na internet, e robôs procuram sistemas com essa versão.",
                    ComoCorrigir = v.Corrigidas.Count > 0
                        ? $"Atualize {pacote.Nome} para {string.Join(" ou ", v.Corrigidas)} ou superior e rode os testes."
                        : $"Ainda não há versão corrigida: avalie trocar {pacote.Nome} ou mitigar conforme o aviso ({v.Id}).",
                });
            }
        }
        return achados;
    }

    public static Vulnerabilidade? Interpretar(string aId, JsonNode? aDetalhe, string aPacote)
    {
        if (aDetalhe == null)
            return new Vulnerabilidade(aId, "(detalhes indisponíveis)", "Medium", [], []);
        if (aDetalhe["withdrawn"] != null) return null;

        var resumo = aDetalhe["summary"]?.GetValue<string>()
                     ?? aDetalhe["details"]?.GetValue<string>()?.Split('\n')[0]
                     ?? "(sem resumo)";
        var aliases = (aDetalhe["aliases"] as JsonArray ?? []).Select(a => a?.GetValue<string>()).Where(a => a != null).Cast<string>().ToList();

        var sevTexto = aDetalhe["database_specific"]?["severity"]?.GetValue<string>()?.ToUpperInvariant();
        if (sevTexto == null && aDetalhe["affected"] is JsonArray afetados)
            sevTexto = afetados.Select(a => a?["ecosystem_specific"]?["severity"]?.GetValue<string>()?.ToUpperInvariant())
                .FirstOrDefault(s => s != null);
        var severidade = sevTexto switch
        {
            "CRITICAL" => "Critical",
            "HIGH" => "High",
            "MODERATE" or "MEDIUM" => "Medium",
            "LOW" => "Low",
            _ => "Medium",
        };

        var corrigidas = (aDetalhe["affected"] as JsonArray ?? [])
            .Where(a => string.Equals(a?["package"]?["name"]?.GetValue<string>(), aPacote, StringComparison.OrdinalIgnoreCase))
            .SelectMany(a => a?["ranges"] as JsonArray ?? [])
            .SelectMany(r => r?["events"] as JsonArray ?? [])
            .Select(e => e?["fixed"]?.GetValue<string>())
            .Where(f => f != null).Cast<string>()
            .Distinct().ToList();

        return new Vulnerabilidade(aId, resumo, severidade, aliases, corrigidas);
    }
}
