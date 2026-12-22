using System.Diagnostics;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Checks;

/// <summary>
/// Bloco B: roda um controle em cada eixo (Anonimo, PerfilA, PerfilB) e devolve uma linha por eixo.
/// Eixo que não roda (sem credencial, nível Passivo, login que falhou) vira NaoAplicavel com motivo,
/// e o módulo continua. Só é usado com Fidelidade:Checks ligado.
/// </summary>
public static class ChecagemPorEixo
{
    public const string NaoAplicavel = "NaoAplicavel";
    public const string Incompleto = "Incompleto";

    public static readonly ContextoSessao[] TodosEixos =
        [ContextoSessao.Anonimo, ContextoSessao.PerfilA, ContextoSessao.PerfilB];

    public static bool TemCredencial(Alvo aAlvo) =>
        !string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) && !string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash);

    public static async Task<List<ResultadoControle>> ExecutarAsync(
        ICheckRule aRegra, Alvo aAlvo, int aRunCheckagemId, ContextoExecucao aCtx, bool aTemCredencial,
        Func<Models.SessaoAlvo, HttpClient> aCriarCliente, CancellationToken aCt)
    {
        var linhas = new List<ResultadoControle>();
        foreach (var eixo in TodosEixos)
        {
            var motivo = aCtx.MotivoNaoAplicavel(eixo, aTemCredencial);
            Models.SessaoAlvo? sessao = null;
            if (motivo == null)
            {
                try { sessao = await aCtx.SessaoAsync(eixo, aCt); }
                catch (InvalidOperationException ex) { motivo = Cortar($"login falhou: {ex.Message}", 200); }
            }

            if (sessao == null)
            {
                linhas.Add(new ResultadoControle
                {
                    RunCheckagemId = aRunCheckagemId,
                    ControleCodigo = aRegra.Codigo,
                    NomeControle = aRegra.Nome,
                    Categoria = aRegra.Categoria,
                    Status = NaoAplicavel,
                    Detalhe = $"Eixo {eixo} não se aplica: {motivo}.",
                    Eixo = eixo.ToString(),
                    NaoAplicavelMotivo = motivo,
                    DuracaoMs = 0,
                });
                continue;
            }

            var sw = Stopwatch.StartNew();
            ResultadoCheck resultado;
            using (var cliente = aCriarCliente(sessao))
            {
                try { resultado = await aRegra.ExecutarAsync(aAlvo, cliente, aCt); }
                catch (Exception ex) when (ex is not OrcamentoEsgotadoException
                                           && (ex is not OperationCanceledException || !aCt.IsCancellationRequested))
                {
                    resultado = new(aRegra.Codigo, aRegra.Nome, aRegra.Categoria,
                        StatusControle.Aviso, $"Erro ao executar: {ex.Message}");
                }
            }
            sw.Stop();

            linhas.Add(new ResultadoControle
            {
                RunCheckagemId = aRunCheckagemId,
                ControleCodigo = resultado.ControleCodigo,
                NomeControle = resultado.NomeControle,
                Categoria = resultado.Categoria,
                Status = resultado.Status.ToString(),
                Detalhe = resultado.Detalhe,
                Evidencia = resultado.Evidencia,
                Recomendacao = resultado.Recomendacao,
                DuracaoMs = (int)sw.ElapsedMilliseconds,
                Eixo = eixo.ToString(),
            });
        }
        return linhas;
    }

    public sealed record ResultadoChecagemEixos(string Status, int Passou, int Falhou, int Aviso, string? Motivo);

    /// <summary>
    /// Roda todos os controles por eixo, gravando cada linha. Bloco E: com orçamento, cada requisição
    /// consome do saldo de "Checks"; estouro grava uma linha Incompleto com o motivo e o run termina
    /// Incompleto (nunca Concluido).
    /// </summary>
    public static async Task<ResultadoChecagemEixos> ExecutarTodasAsync(
        IReadOnlyList<ICheckRule> aRegras, Alvo aAlvo, int aRunCheckagemId, ContextoExecucao aCtx, bool aTemCredencial,
        OrcamentoRun? aOrcamento, Func<ResultadoControle, Task> aSalvar, Func<int, Task>? aProgresso, CancellationToken aCt)
    {
        var passou = 0; var falhou = 0; var aviso = 0;
        var handlers = new List<OrcamentoHandler>();
        HttpClient Criar(Models.SessaoAlvo aSessao) => ClienteDoEixo(aSessao, aOrcamento, handlers);

        try
        {
            for (var i = 0; i < aRegras.Count; i++)
            {
                var linhas = await ExecutarAsync(aRegras[i], aAlvo, aRunCheckagemId, aCtx, aTemCredencial, Criar, aCt);
                aCt.ThrowIfCancellationRequested();
                // controle que engoliu a exceção do orçamento: o handler guardou, sobe aqui
                if (handlers.Select(h => h.Esgotado).FirstOrDefault(e => e != null) is { } esgotou) throw esgotou;

                foreach (var linha in linhas)
                {
                    if (linha.Status == nameof(StatusControle.Passou)) passou++;
                    else if (linha.Status == nameof(StatusControle.Falhou)) falhou++;
                    else if (linha.Status == nameof(StatusControle.Aviso)) aviso++;
                    await aSalvar(linha);
                }
                if (aProgresso != null) await aProgresso((int)((i + 1) * 100.0 / aRegras.Count));
            }
            return new ResultadoChecagemEixos("Concluido", passou, falhou, aviso, null);
        }
        catch (OrcamentoEsgotadoException ex)
        {
            await aSalvar(new ResultadoControle
            {
                RunCheckagemId = aRunCheckagemId,
                ControleCodigo = "ORCAMENTO",
                NomeControle = "Orçamento de requisições",
                Categoria = "Fidelidade",
                Status = Incompleto,
                Detalhe = ex.Message,
                DuracaoMs = 0,
            });
            return new ResultadoChecagemEixos(Incompleto, passou, falhou, aviso, ex.Message);
        }
    }

    /// <summary>Bloco B: cliente com a identidade do eixo (sem cookie compartilhado entre eixos).</summary>
    public static HttpClient ClienteDoEixo(Models.SessaoAlvo aSessao) => ClienteDoEixo(aSessao, null, null);

    internal static HttpClient ClienteDoEixo(Models.SessaoAlvo aSessao, OrcamentoRun? aOrcamento, List<OrcamentoHandler>? aHandlers)
    {
        var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        HttpMessageHandler pipeline = handler;
        if (aOrcamento != null)
        {
            var orcamento = new OrcamentoHandler(aOrcamento, Fidelidade.Checks, handler);
            aHandlers?.Add(orcamento);
            pipeline = orcamento;
        }
        var cliente = new HttpClient(pipeline) { Timeout = TimeSpan.FromSeconds(20) };
        cliente.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Checagem/1.0");
        cliente.DefaultRequestHeaders.Add("X-RadTestSecurity", "checagem-controlada");
        SessaoHttp.Aplicar(cliente.DefaultRequestHeaders, aSessao);
        return cliente;
    }

    private static string Cortar(string aTexto, int aMax) => aTexto.Length <= aMax ? aTexto : aTexto[..aMax];
}
