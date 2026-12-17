using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

/// <summary>Campos do formulário (multipart, por causa do .zip opcional).</summary>
public class IniciarArquivosForm
{
    public int AlvoId { get; set; }
    public bool VarrerSite { get; set; } = true;
    public bool VarrerCodigo { get; set; }
    public string? OrigemCodigo { get; set; }   // Pasta | Zip
    public string? CaminhoCodigo { get; set; }  // quando Pasta
    public IFormFile? Zip { get; set; }         // quando Zip
}

public interface IArquivosService
{
    Task<int> IniciarAsync(IniciarArquivosForm aForm, int aUsuarioId, string? aPapel);
    Task<Dtos.RunArquivosDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunArquivosDto>> ListarPorAlvoAsync(int aAlvoId);
    Task<string?> UltimaPastaAsync(int aAlvoId);
    IReadOnlyList<string> PastasPermitidas { get; }
}

public class ArquivosService(
    IAlvoRepository aAlvoRepo,
    IArquivosRepository aRepo,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue,
    IConfiguration aConfig) : IArquivosService
{
    public const long MaxBytesZip = 200L * 1024 * 1024;

    public static string CaminhoZip(int aRunId) =>
        Path.Combine(Path.GetTempPath(), "RadTestSecurity", "arquivos", $"run-{aRunId}.zip");

    public IReadOnlyList<string> PastasPermitidas =>
        aConfig.GetSection("Arquivos:PastasPermitidas").Get<string[]>()?
            .Where(p => !string.IsNullOrWhiteSpace(p)).ToList() ?? [];

    public async Task<int> IniciarAsync(IniciarArquivosForm aForm, int aUsuarioId, string? aPapel)
    {
        if (!aForm.VarrerSite && !aForm.VarrerCodigo)
            throw new InvalidOperationException("Escolha pelo menos uma frente: site e/ou código.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aForm.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aForm.AlvoId} não encontrado.");

        string? origem = null, caminho = null;
        if (aForm.VarrerCodigo)
        {
            origem = aForm.OrigemCodigo?.Trim();
            if (origem == "Pasta")
                caminho = ValidarPasta(aForm.CaminhoCodigo, aPapel);
            else if (origem == "Zip")
                caminho = ValidarZip(aForm.Zip);
            else
                throw new InvalidOperationException("Origem do código inválida. Use Pasta ou Zip.");
        }

        var run = new RunArquivos
        {
            AlvoId = alvo.Id,
            VarrerSite = aForm.VarrerSite,
            VarrerCodigo = aForm.VarrerCodigo,
            OrigemCodigo = origem,
            CaminhoCodigo = caminho,
            IniciadoPorId = aUsuarioId,
        };
        var runId = await aRepo.CriarAsync(run);

        if (origem == "Zip")
        {
            var destino = CaminhoZip(runId);
            Directory.CreateDirectory(Path.GetDirectoryName(destino)!);
            await using var arquivo = File.Create(destino);
            await aForm.Zip!.CopyToAsync(arquivo);
        }

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarArquivos",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Arquivos",
            Detalhes = $"Site: {aForm.VarrerSite} | Código: {(aForm.VarrerCodigo ? $"{origem} {caminho}" : "não")}"
        });

        await aJobQueue.EnqueueArquivos(alvo.Id, runId);
        return runId;
    }

    /// <summary>
    /// Ler pastas do servidor é poderoso: só dentro das pastas liberadas em Arquivos:PastasPermitidas.
    /// Sem lista configurada, só Admin pode apontar uma pasta.
    /// </summary>
    private string ValidarPasta(string? aCaminho, string? aPapel)
    {
        if (string.IsNullOrWhiteSpace(aCaminho))
            throw new InvalidOperationException("Informe a pasta do código.");

        string completo;
        try { completo = Path.GetFullPath(aCaminho.Trim()); }
        catch { throw new InvalidOperationException("Caminho de pasta inválido."); }

        var permitidas = PastasPermitidas;
        if (permitidas.Count == 0)
        {
            if (aPapel != "Admin")
                throw new InvalidOperationException(
                    "Nenhuma pasta liberada em Arquivos:PastasPermitidas (appsettings). " +
                    "Peça a um Admin para liberar a pasta dos projetos, ou envie um .zip.");
        }
        else if (!permitidas.Any(p => DentroDe(completo, p)))
        {
            throw new InvalidOperationException(
                $"A pasta precisa estar dentro de: {string.Join(" ; ", permitidas)}.");
        }

        if (!Directory.Exists(completo))
            throw new InvalidOperationException($"A pasta '{completo}' não existe ou a API não tem acesso.");

        return completo;
    }

    public static bool DentroDe(string aCaminho, string aRaiz)
    {
        var raiz = Path.GetFullPath(aRaiz).TrimEnd('\\', '/');
        var caminho = Path.GetFullPath(aCaminho).TrimEnd('\\', '/');
        return caminho.Equals(raiz, StringComparison.OrdinalIgnoreCase)
               || caminho.StartsWith(raiz + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private static string ValidarZip(IFormFile? aZip)
    {
        if (aZip == null || aZip.Length == 0)
            throw new InvalidOperationException("Envie o .zip da pasta de publicação.");
        if (aZip.Length > MaxBytesZip)
            throw new InvalidOperationException($"O .zip passa de {MaxBytesZip / 1024 / 1024} MB.");
        if (!aZip.FileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("O arquivo precisa ser .zip.");

        using var s = aZip.OpenReadStream();
        Span<byte> cabecalho = stackalloc byte[2];
        if (s.Read(cabecalho) < 2 || cabecalho[0] != 'P' || cabecalho[1] != 'K')
            throw new InvalidOperationException("O arquivo enviado não é um .zip válido.");

        return Path.GetFileName(aZip.FileName);
    }

    public async Task<Dtos.RunArquivosDto?> BuscarAsync(int aId)
    {
        var run = await aRepo.BuscarAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "");
    }

    public async Task<List<Dtos.RunArquivosDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        var runs = await aRepo.ListarPorAlvoAsync(aAlvoId);
        return runs.Select(r => MapToDto(r, alvo?.Nome ?? "")).ToList();
    }

    public async Task<string?> UltimaPastaAsync(int aAlvoId) =>
        (await aRepo.BuscarUltimoComPastaAsync(aAlvoId))?.CaminhoCodigo;

    private static Dtos.RunArquivosDto MapToDto(RunArquivos aRun, string aAlvoNome) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.VarrerSite, aRun.VarrerCodigo,
            aRun.OrigemCodigo, aRun.CaminhoCodigo, aRun.Status, aRun.Progresso,
            aRun.TotalVerificados, aRun.Criticos, aRun.Altos, aRun.Medios, aRun.Baixos,
            aRun.ResumoNarrativa, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Achados.Select(a => new Dtos.AchadoArquivoDto(
                a.Id, a.Frente, a.RegraCodigo, a.Titulo, a.Local, a.Severidade,
                a.Evidencia, a.PorQue, a.ComoCorrigir)).ToList());
}
