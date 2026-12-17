using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Varredura;

namespace RadTestSecurity.Api.Services;

/// <summary>Formulário (multipart por causa do .zip opcional da publicação).</summary>
public class IniciarVarreduraForm
{
    public int AlvoId { get; set; }
    public string? Versao { get; set; }
    public bool ConfirmacaoExplicita { get; set; }
    public string? CaminhoCodigo { get; set; }   // pasta do repositório (opcional)
    public IFormFile? Zip { get; set; }          // ou .zip da publicação (opcional)
    public string Perfil { get; set; } = PerfilVarredura.Completo;
    public bool ConfirmouProducao { get; set; }
    public List<string>? Etapas { get; set; }
}

public interface IVarreduraService
{
    Task<int> IniciarAsync(IniciarVarreduraForm aForm, int aUsuarioId, string? aPapel, string aOrigem = "Manual");
    Task<Dtos.RunVarreduraDto?> BuscarAsync(int aId);
    Task<List<Dtos.RunVarreduraDto>> ListarPorAlvoAsync(int aAlvoId);
    Task<bool> CancelarAsync(int aId, int aUsuarioId);

    Task<PoliticaVarredura> PoliticaPadraoAsync();
    Task AtualizarPoliticaAsync(PoliticaVarredura aPolitica, int aUsuarioId);

    Task<List<ExcecaoAchado>> ListarExcecoesAsync(int aAlvoId);
    Task<int> CriarExcecaoAsync(Dtos.CriarExcecaoDto aDto, int aUsuarioId);
    Task<bool> RevogarExcecaoAsync(int aId, int aUsuarioId);
}

public class VarreduraService(
    IVarreduraRepository aRepo,
    IAlvoRepository aAlvoRepo,
    IArquivosService aArquivos,
    IAuditRepository aAuditRepo,
    IJobQueueService aJobQueue) : IVarreduraService
{
    private static readonly string[] _ordem = ["Recon", "Arquivos", "Checkagem", "Validacao", "SqliLab", "Dast", "Exploracao", "Carga"];

    public static List<string> EtapasDaPolitica(PoliticaVarredura aPolitica, string aPerfil) =>
        _ordem.Where(t => PerfilVarredura.Permite(aPerfil, t) && t switch
        {
            "Recon" => aPolitica.RodarRecon,
            "Arquivos" => aPolitica.RodarArquivos,
            "Checkagem" => aPolitica.RodarCheckagem,
            "Validacao" => aPolitica.RodarValidacao,
            "SqliLab" => aPolitica.RodarSqliLab,
            "Dast" => aPolitica.RodarDast,
            "Exploracao" => aPolitica.RodarExploracao,
            "Carga" => aPolitica.RodarCarga,
            _ => false,
        }).ToList();

    public async Task<int> IniciarAsync(IniciarVarreduraForm aForm, int aUsuarioId, string? aPapel, string aOrigem = "Manual")
    {
        if (!aForm.ConfirmacaoExplicita)
            throw new InvalidOperationException(
                "Confirmação obrigatória: a varredura roda SQLi (leitura), DAST e carga leve contra o alvo.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aForm.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aForm.AlvoId} não encontrado.");
        if (!PerfilVarredura.Todos.Contains(aForm.Perfil))
            throw new InvalidOperationException($"Perfil inválido: {aForm.Perfil}.");
        if (alvo.Ambiente == "Cliente" && !aForm.ConfirmouProducao)
            throw new InvalidOperationException(
                "Alvo de produção: confirme o teste. Use o perfil Passivo para produção sensível — ele só observa.");

        var politica = await aRepo.BuscarPoliticaPadraoAsync()
            ?? throw new InvalidOperationException("Nenhuma política de varredura cadastrada. Rode o script 009_create_varredura.sql.");
        var tipos = EtapasDaPolitica(politica, aForm.Perfil);
        if (aForm.Etapas is { Count: > 0 } filtro)
        {
            var desconhecidas = filtro.Except(tipos).ToList();
            if (desconhecidas.Count > 0)
                throw new InvalidOperationException($"Etapa fora da política ou do perfil: {string.Join(", ", desconhecidas)}.");
            tipos = tipos.Where(filtro.Contains).ToList();
        }
        if (tipos.Count == 0)
            throw new InvalidOperationException("A política está com todas as etapas desligadas.");

        var versao = string.IsNullOrWhiteSpace(aForm.Versao) ? null : aForm.Versao.Trim()[..Math.Min(aForm.Versao.Trim().Length, 64)];

        // Arquivos é a primeira etapa e já sai disparada aqui: é ela que recebe a pasta / o .zip.
        // Se a pasta não for permitida, falha agora, antes de criar a varredura.
        var etapas = new List<VarreduraEtapa>();
        foreach (var (tipo, ordem) in tipos.Select((t, i) => (t, i + 1)))
            etapas.Add(new VarreduraEtapa { Tipo = tipo, Ordem = ordem, Status = "Pendente" });

        var etapaArquivos = etapas.FirstOrDefault(e => e.Tipo == "Arquivos");
        if (etapaArquivos != null)
        {
            var temPasta = !string.IsNullOrWhiteSpace(aForm.CaminhoCodigo);
            var temZip = aForm.Zip is { Length: > 0 };
            etapaArquivos.RunId = await aArquivos.IniciarAsync(new IniciarArquivosForm
            {
                AlvoId = alvo.Id,
                VarrerSite = true,
                VarrerCodigo = temPasta || temZip,
                OrigemCodigo = temZip ? "Zip" : temPasta ? "Pasta" : null,
                CaminhoCodigo = aForm.CaminhoCodigo,
                Zip = aForm.Zip,
            }, aUsuarioId, aPapel);
            etapaArquivos.Status = "Rodando";
            etapaArquivos.IniciadoEm = DateTime.UtcNow;
        }

        var run = new RunVarredura
        {
            AlvoId = alvo.Id,
            PoliticaId = politica.Id,
            PoliticaJson = JsonSerializer.Serialize(politica),
            Versao = versao,
            Origem = aOrigem,
            Perfil = aForm.Perfil,
            IniciadoPorId = aUsuarioId,
        };
        var runId = await aRepo.CriarAsync(run, etapas);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId,
            Acao = "IniciarVarredura",
            AlvoId = alvo.Id,
            AlvoNome = alvo.Nome,
            RunId = runId,
            RunTipo = "Varredura",
            Detalhes = $"Versão: {versao ?? "—"} | Etapas: {string.Join(", ", tipos)} | Origem: {aOrigem} | Perfil: {aForm.Perfil} | Ambiente: {alvo.Ambiente}"
        });

        await aJobQueue.EnqueueVarredura(alvo.Id, runId);
        return runId;
    }

    public async Task<Dtos.RunVarreduraDto?> BuscarAsync(int aId)
    {
        var run = await aRepo.BuscarAsync(aId);
        if (run == null) return null;
        var alvo = await aAlvoRepo.BuscarPorIdAsync(run.AlvoId);
        return MapToDto(run, alvo?.Nome ?? "", completo: true);
    }

    public async Task<List<Dtos.RunVarreduraDto>> ListarPorAlvoAsync(int aAlvoId)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId);
        return (await aRepo.ListarPorAlvoAsync(aAlvoId)).Select(r => MapToDto(r, alvo?.Nome ?? "", completo: false)).ToList();
    }

    public async Task<bool> CancelarAsync(int aId, int aUsuarioId)
    {
        var ok = await aRepo.CancelarAsync(aId);
        if (ok)
            await aAuditRepo.RegistrarAsync(new AuditLog
            {
                UsuarioId = aUsuarioId, Acao = "CancelarVarredura", RunId = aId, RunTipo = "Varredura",
            });
        return ok;
    }

    // ─── Política ───────────────────────────────────────────────

    public async Task<PoliticaVarredura> PoliticaPadraoAsync() =>
        await aRepo.BuscarPoliticaPadraoAsync()
        ?? throw new InvalidOperationException("Nenhuma política de varredura cadastrada. Rode o script 009_create_varredura.sql.");

    public async Task AtualizarPoliticaAsync(PoliticaVarredura aPolitica, int aUsuarioId)
    {
        if (aPolitica.ScoreMinimoCheckagem is < 0 or > 100)
            throw new InvalidOperationException("Score mínimo deve ficar entre 0 e 100.");
        if (aPolitica.MaxDastHigh is < 0 or > 1000)
            throw new InvalidOperationException("Máximo de alertas High do DAST inválido.");
        if (aPolitica.MaxTaxaErroCarga is < 0 or > 100)
            throw new InvalidOperationException("Taxa de erro máxima deve ficar entre 0 e 100%.");
        if (aPolitica.MaxP95Ms is < 50 or > 120_000)
            throw new InvalidOperationException("p95 máximo deve ficar entre 50 ms e 120 s.");
        if (EtapasDaPolitica(aPolitica, PerfilVarredura.Completo).Count == 0)
            throw new InvalidOperationException("Deixe pelo menos uma etapa ligada.");

        var atual = await PoliticaPadraoAsync();
        aPolitica.Id = atual.Id;
        aPolitica.AlteradoPorId = aUsuarioId;
        await aRepo.AtualizarPoliticaAsync(aPolitica);

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId, Acao = "AlterarPoliticaVarredura",
            Detalhes = JsonSerializer.Serialize(aPolitica),
        });
    }

    // ─── Exceções (aceite de risco) ─────────────────────────────

    public Task<List<ExcecaoAchado>> ListarExcecoesAsync(int aAlvoId) => aRepo.ListarExcecoesAsync(aAlvoId, aSoAtivas: false);

    public async Task<int> CriarExcecaoAsync(Dtos.CriarExcecaoDto aDto, int aUsuarioId)
    {
        if (string.IsNullOrWhiteSpace(aDto.Justificativa) || aDto.Justificativa.Trim().Length < 15)
            throw new InvalidOperationException("Escreva uma justificativa de verdade (mínimo 15 caracteres): por que esse risco é aceitável?");
        if (string.IsNullOrWhiteSpace(aDto.Etapa) || string.IsNullOrWhiteSpace(aDto.Chave))
            throw new InvalidOperationException("Achado inválido.");
        if (aDto.Chave.StartsWith("ETAPA:"))
            throw new InvalidOperationException("Não dá para aceitar uma etapa que não rodou: faça a etapa rodar ou desligue-a na política.");

        var dias = aDto.DiasValidade ?? 90;
        if (dias is < 1 or > 365)
            throw new InvalidOperationException("A exceção vale de 1 a 365 dias.");

        var alvo = await aAlvoRepo.BuscarPorIdAsync(aDto.AlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aDto.AlvoId} não encontrado.");

        var id = await aRepo.CriarExcecaoAsync(new ExcecaoAchado
        {
            AlvoId = alvo.Id,
            Etapa = aDto.Etapa,
            Chave = aDto.Chave[..Math.Min(aDto.Chave.Length, 512)],
            Titulo = aDto.Titulo[..Math.Min(aDto.Titulo.Length, 256)],
            Justificativa = aDto.Justificativa.Trim()[..Math.Min(aDto.Justificativa.Trim().Length, 1024)],
            ValidaAte = DateTime.UtcNow.AddDays(dias),
            CriadoPorId = aUsuarioId,
        });

        await aAuditRepo.RegistrarAsync(new AuditLog
        {
            UsuarioId = aUsuarioId, Acao = "CriarExcecaoAchado", AlvoId = alvo.Id, AlvoNome = alvo.Nome,
            Detalhes = $"{aDto.Etapa} | {aDto.Chave} | {dias} dias | {aDto.Justificativa}",
        });
        return id;
    }

    public async Task<bool> RevogarExcecaoAsync(int aId, int aUsuarioId)
    {
        var ok = await aRepo.RevogarExcecaoAsync(aId, aUsuarioId);
        if (ok)
            await aAuditRepo.RegistrarAsync(new AuditLog
            {
                UsuarioId = aUsuarioId, Acao = "RevogarExcecaoAchado", Detalhes = $"Exceção #{aId}",
            });
        return ok;
    }

    private static Dtos.RunVarreduraDto MapToDto(RunVarredura aRun, string aAlvoNome, bool completo) =>
        new(aRun.Id, aRun.AlvoId, aAlvoNome, aRun.Versao, aRun.Origem, aRun.Perfil, aRun.Status, aRun.Progresso,
            aRun.EtapaAtual, aRun.Veredito, aRun.Bloqueios, aRun.Ressalvas, aRun.Aceitos,
            completo ? aRun.ResumoNarrativa : null, aRun.IniciadoEm, aRun.ConcluidoEm,
            aRun.Etapas.Select(e => new Dtos.VarreduraEtapaDto(e.Ordem, e.Tipo, e.RunId, e.Status, e.Resumo, e.Bloqueios, e.Ressalvas)).ToList(),
            completo && aRun.MotivosJson != null ? JsonSerializer.Deserialize<List<Motivo>>(aRun.MotivosJson) ?? [] : [],
            completo ? JsonSerializer.Deserialize<PoliticaVarredura>(aRun.PoliticaJson) : null);
}
