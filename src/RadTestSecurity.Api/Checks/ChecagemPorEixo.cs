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
                catch (Exception ex) when (ex is not OperationCanceledException || !aCt.IsCancellationRequested)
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

    private static string Cortar(string aTexto, int aMax) => aTexto.Length <= aMax ? aTexto : aTexto[..aMax];
}
