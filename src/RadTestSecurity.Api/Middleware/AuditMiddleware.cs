using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Middleware;

/// <summary>
/// Registra em AuditLog as mutações autenticadas (POST/PUT/DELETE/PATCH).
/// Falha de auditoria não interrompe a requisição.
/// </summary>
public class AuditMiddleware(RequestDelegate aNext, ILogger<AuditMiddleware> aLogger)
{
    private static readonly HashSet<string> _metodosAuditados =
        new(StringComparer.OrdinalIgnoreCase) { "POST", "PUT", "DELETE", "PATCH" };

    public async Task InvokeAsync(HttpContext aCtx, IAuditRepository aAuditRepo)
    {
        await aNext(aCtx);

        if (!_metodosAuditados.Contains(aCtx.Request.Method))
            return;

        var path = aCtx.Request.Path.Value ?? "";
        if (path.StartsWith("/swagger", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/health", StringComparison.OrdinalIgnoreCase))
            return;

        try
        {
            var usuarioIdRaw = aCtx.User.FindFirst("sub")?.Value;
            int? usuarioId = int.TryParse(usuarioIdRaw, out var id) ? id : null;

            var acao = InferirAcao(aCtx.Request.Method, path);
            var (runTipo, runId, alvoId) = ExtrairContexto(path);

            await aAuditRepo.RegistrarAsync(new AuditLog
            {
                UsuarioId = usuarioId,
                UsuarioEmail = aCtx.User.FindFirst("email")?.Value,
                Acao = acao,
                AlvoId = alvoId,
                RunId = runId,
                RunTipo = runTipo,
                Ip = aCtx.Connection.RemoteIpAddress?.ToString(),
                Detalhes = JsonSerializer.Serialize(new
                {
                    metodo = aCtx.Request.Method,
                    path,
                    status = aCtx.Response.StatusCode
                })
            });
        }
        catch (Exception ex)
        {
            aLogger.LogWarning(ex, "Falha ao gravar auditoria de {Method} {Path}",
                aCtx.Request.Method, path);
        }
    }

    private static string InferirAcao(string aMetodo, string aPath)
    {
        if (aPath.Contains("/auth/login", StringComparison.OrdinalIgnoreCase)) return "Login";
        if (aPath.Contains("/checkagens", StringComparison.OrdinalIgnoreCase)) return "IniciarCheckagem";
        if (aPath.Contains("/dast", StringComparison.OrdinalIgnoreCase) && aMetodo == "POST") return "IniciarDast";
        if (aPath.Contains("/dast", StringComparison.OrdinalIgnoreCase) && aMetodo == "DELETE") return "CancelarDast";
        if (aPath.Contains("/carga", StringComparison.OrdinalIgnoreCase) && aMetodo == "POST") return "IniciarCarga";
        if (aPath.Contains("/validacoes", StringComparison.OrdinalIgnoreCase) && aMetodo == "POST") return "IniciarValidacao";
        if (aPath.Contains("/provas", StringComparison.OrdinalIgnoreCase) && aMetodo == "POST") return "ProvaNavegador";
        if (aPath.Contains("/carga", StringComparison.OrdinalIgnoreCase) && aMetodo == "DELETE") return "CancelarCarga";
        if (aPath.Contains("/alvos", StringComparison.OrdinalIgnoreCase) && aMetodo == "POST") return "CriarAlvo";
        if (aPath.Contains("/alvos", StringComparison.OrdinalIgnoreCase) && aMetodo == "PUT") return "AtualizarAlvo";
        if (aPath.Contains("/alvos", StringComparison.OrdinalIgnoreCase) && aMetodo == "DELETE") return "DesativarAlvo";
        if (aPath.Contains("/configuracoes", StringComparison.OrdinalIgnoreCase)) return "AlterarConfiguracao";
        return $"{aMetodo} {aPath}";
    }

    private static (string? RunTipo, int? RunId, int? AlvoId) ExtrairContexto(string aPath)
    {
        var partes = aPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        int? ParseIdx(int i) =>
            i < partes.Length && int.TryParse(partes[i], out var n) ? n : null;

        if (partes.Length >= 2 && partes[0] == "api")
        {
            return partes[1] switch
            {
                "checkagens" when partes.Length >= 3 => ("Checkagem", ParseIdx(2), null),
                "dast" when partes.Length >= 3 => ("Dast", ParseIdx(2), null),
                "carga" when partes.Length >= 3 => ("Carga", ParseIdx(2), null),
                "alvos" when partes.Length >= 3 => (null, null, ParseIdx(2)),
                _ => (null, null, null)
            };
        }

        return (null, null, null);
    }
}
