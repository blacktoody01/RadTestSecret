using System.ComponentModel;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>Um arquivo a analisar, venha de pasta ou de .zip. Caminho relativo com '/'.</summary>
public record ArquivoFonte(string Caminho, long Tamanho, Func<Stream> Abrir);

public static class FontesCodigo
{
    public const long MaxBytesConteudo = 2 * 1024 * 1024;   // só lê conteúdo de arquivos até 2 MB
    public const int MaxArquivos = 100_000;

    private static readonly HashSet<string> _pastasIgnoradas = new(StringComparer.OrdinalIgnoreCase)
    { "node_modules", ".git", "bin", "obj", "packages", ".vs", ".idea", "TestResults", ".nuget" };

    private static readonly HashSet<string> _extBinarias = new(StringComparer.OrdinalIgnoreCase)
    {
        ".dll", ".exe", ".pdb", ".so", ".dylib", ".class", ".jar", ".nupkg", ".snupkg", ".bin", ".obj",
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz", ".tif", ".tiff",
        ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".zip", ".7z", ".rar", ".gz", ".tgz", ".tar", ".mp3", ".mp4", ".avi", ".mov", ".wav",
        ".mdf", ".ldf", ".bak", ".bacpac", ".sqlite", ".sqlite3", ".db", ".pfx", ".p12", ".jks", ".keystore",
    };

    public static bool EhBinarioPelaExtensao(string aCaminho) => _extBinarias.Contains(RegrasConteudo.Ext(aCaminho));

    // ─── Pasta ──────────────────────────────────────────────────

    /// <summary>Percorre a pasta pulando node_modules, bin, obj, .git... e links simbólicos.</summary>
    public static IEnumerable<ArquivoFonte> DaPasta(string aRaiz)
    {
        var opcoes = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
        };
        var pilha = new Stack<string>();
        pilha.Push(aRaiz);
        var total = 0;

        while (pilha.Count > 0)
        {
            var dir = pilha.Pop();
            foreach (var sub in Directory.EnumerateDirectories(dir, "*", opcoes))
                if (!_pastasIgnoradas.Contains(Path.GetFileName(sub)))
                    pilha.Push(sub);

            foreach (var arq in Directory.EnumerateFiles(dir, "*", opcoes))
            {
                if (++total > MaxArquivos) yield break;
                yield return DoDisco(aRaiz, arq);
            }
        }
    }

    /// <summary>Usa a lista do git (o que seria commitado: rastreados + novos não ignorados).</summary>
    public static IEnumerable<ArquivoFonte> DaListaGit(string aRaiz, IEnumerable<string> aCaminhosRelativos)
    {
        foreach (var rel in aCaminhosRelativos.Take(MaxArquivos))
        {
            var completo = Path.GetFullPath(Path.Combine(aRaiz, rel));
            if (!completo.StartsWith(Path.GetFullPath(aRaiz), StringComparison.OrdinalIgnoreCase)) continue;
            if (!File.Exists(completo)) continue; // apagado mas ainda rastreado
            if (rel.Split('/').Any(p => p.Equals("node_modules", StringComparison.OrdinalIgnoreCase))) continue;
            yield return DoDisco(aRaiz, completo);
        }
    }

    private static ArquivoFonte DoDisco(string aRaiz, string aCompleto)
    {
        var rel = Path.GetRelativePath(aRaiz, aCompleto).Replace('\\', '/');
        long tamanho;
        try { tamanho = new FileInfo(aCompleto).Length; } catch { tamanho = 0; }
        return new ArquivoFonte(rel, tamanho, () => File.OpenRead(aCompleto));
    }

    // ─── .zip ───────────────────────────────────────────────────

    /// <summary>
    /// Lê as entradas direto do .zip, sem extrair para o disco (sem risco de zip-slip).
    /// O chamador é dono do ZipArchive e deve descartá-lo.
    /// </summary>
    public static IEnumerable<ArquivoFonte> DoZip(ZipArchive aZip)
    {
        var total = 0;
        foreach (var entrada in aZip.Entries)
        {
            if (entrada.FullName.EndsWith('/') || entrada.FullName.EndsWith('\\')) continue;
            var rel = entrada.FullName.Replace('\\', '/').TrimStart('/');
            if (rel.Split('/').Any(p => p.Equals("node_modules", StringComparison.OrdinalIgnoreCase))) continue;
            if (++total > MaxArquivos) yield break;
            var e = entrada;
            yield return new ArquivoFonte(rel, e.Length, () => e.Open());
        }
    }

    // ─── Leitura de texto ───────────────────────────────────────

    /// <summary>Lê no máximo 2 MB. Devolve null se o arquivo for binário.</summary>
    public static string? LerTexto(ArquivoFonte aArquivo)
    {
        if (EhBinarioPelaExtensao(aArquivo.Caminho) || aArquivo.Tamanho > MaxBytesConteudo) return null;
        try
        {
            using var stream = aArquivo.Abrir();
            var buffer = new byte[(int)Math.Min(MaxBytesConteudo, Math.Max(aArquivo.Tamanho, 0)) + 1];
            var lidos = 0;
            int n;
            while (lidos < buffer.Length && (n = stream.Read(buffer, lidos, buffer.Length - lidos)) > 0)
                lidos += n;
            return DecodificarTexto(buffer.AsSpan(0, Math.Min(lidos, (int)MaxBytesConteudo)));
        }
        catch
        {
            return null;
        }
    }

    public static string? DecodificarTexto(ReadOnlySpan<byte> aBytes)
    {
        var amostra = aBytes[..Math.Min(aBytes.Length, 8000)];
        if (amostra.IndexOf((byte)0) >= 0) return null; // tem byte nulo → binário
        return Encoding.UTF8.GetString(aBytes);
    }
}

/// <summary>
/// Chamadas ao git em modo somente leitura. Desliga o fsmonitor para que um repositório
/// malicioso não execute comandos ao ser varrido.
/// </summary>
public static class GitLeitura
{
    public static async Task<(bool Ok, string Saida)> RodarAsync(string aPasta, CancellationToken aCt, params string[] aArgs)
    {
        var psi = new ProcessStartInfo("git")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-c"); psi.ArgumentList.Add("core.fsmonitor=false");
        psi.ArgumentList.Add("-c"); psi.ArgumentList.Add("core.quotepath=off");
        psi.ArgumentList.Add("-C"); psi.ArgumentList.Add(aPasta);
        foreach (var a in aArgs) psi.ArgumentList.Add(a);
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GIT_OPTIONAL_LOCKS"] = "0";

        try
        {
            using var proc = Process.Start(psi);
            if (proc == null) return (false, "");

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(aCt);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));

            var saidaTask = LerLimitadoAsync(proc.StandardOutput, 20 * 1024 * 1024);
            var erroTask = proc.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await proc.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* já saiu */ }
                return (false, "");
            }
            var saida = await saidaTask;
            await erroTask;
            return (proc.ExitCode == 0, saida);
        }
        catch (Win32Exception)
        {
            return (false, ""); // git não instalado
        }
    }

    private static async Task<string> LerLimitadoAsync(StreamReader aLeitor, int aMaxChars)
    {
        var sb = new StringBuilder();
        var buffer = new char[8192];
        int n;
        while ((n = await aLeitor.ReadAsync(buffer)) > 0)
            if (sb.Length < aMaxChars) sb.Append(buffer, 0, Math.Min(n, aMaxChars - sb.Length));
        return sb.ToString();
    }
}
