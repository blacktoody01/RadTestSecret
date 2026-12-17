using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Connectors;

// ============================================================
// INTERFACE BASE
// ============================================================

public record ConectorInfo(
    string Codigo,
    string Nome,
    List<RotaConhecida> RotasConhecidas
);

public record RotaConhecida(
    string Metodo,
    string Caminho,
    string TipoRota,
    bool PermiteCarga,
    bool PermiteAtaque,
    string? Descricao
);

public interface IConector
{
    string Codigo { get; }
    ConectorInfo ObterInfo();
    Task<bool> TestarConexaoAsync(string aUrlBase, CancellationToken aCt = default);
}

// ============================================================
// CONECTOR: RAD Gestão de Descontos
// ============================================================

public class GestaoDescontoConector : IConector
{
    public string Codigo => "GestaoDesconto";

    public ConectorInfo ObterInfo() => new(
        Codigo: "GestaoDesconto",
        Nome: "RAD Gestão de Descontos",
        RotasConhecidas:
        [
            // Públicas
            new("GET",  "/health",         "Publica",     PermiteCarga: true,  PermiteAtaque: false, "Health anônimo (padrão RAD)"),
            new("GET",  "/",               "Publica",     PermiteCarga: true,  PermiteAtaque: false, "Front estático Next.js (index.html)"),
            new("GET",  "/login/",         "Publica",     PermiteCarga: true,  PermiteAtaque: false, "Página de login (export estático)"),
            new("POST", "/api/auth/login", "Publica",     PermiteCarga: false, PermiteAtaque: true,  "Endpoint de autenticação JWT"),

            // Autenticadas
            new("GET",  "/api/descontos",                  "Autenticada", PermiteCarga: true,  PermiteAtaque: true,  "Lista descontos"),
            new("GET",  "/api/descontos/{id}",             "Autenticada", PermiteCarga: true,  PermiteAtaque: true,  "Desconto por ID"),
            new("POST", "/api/descontos",                  "Autenticada", PermiteCarga: false, PermiteAtaque: true,  "Criar desconto"),
            new("PUT",  "/api/descontos/{id}",             "Autenticada", PermiteCarga: false, PermiteAtaque: true,  "Atualizar desconto"),
            new("DELETE","/api/descontos/{id}",            "Autenticada", PermiteCarga: false, PermiteAtaque: true,  "Remover desconto"),
            new("GET",  "/api/lojas",                      "Autenticada", PermiteCarga: true,  PermiteAtaque: true,  "Lista lojas"),
            new("GET",  "/api/dashboard/resumo",           "Autenticada", PermiteCarga: true,  PermiteAtaque: false, "Dashboard home"),
            new("GET",  "/api/relatorios/descontos-mes",   "Autenticada", PermiteCarga: false, PermiteAtaque: false, "Relatório mensal"),
        ]
    );

    public async Task<bool> TestarConexaoAsync(string aUrlBase, CancellationToken aCt = default)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        try
        {
            var response = await client.GetAsync(aUrlBase + "/health", aCt);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }
}

// ============================================================
// CONECTOR: Genérico
// ============================================================

public class GenericoConector : IConector
{
    public string Codigo => "Generico";

    public ConectorInfo ObterInfo() => new(
        Codigo: "Generico",
        Nome: "Conector Genérico",
        RotasConhecidas:
        [
            new("GET", "/health", "Publica", PermiteCarga: true, PermiteAtaque: false, "Health endpoint"),
            new("GET", "/",       "Publica", PermiteCarga: true, PermiteAtaque: false, "Raiz da aplicação"),
        ]
    );

    public async Task<bool> TestarConexaoAsync(string aUrlBase, CancellationToken aCt = default)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        try
        {
            var response = await client.GetAsync(aUrlBase + "/health", aCt);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }
}

// ============================================================
// FACTORY
// ============================================================

public class ConectorFactory
{
    private readonly Dictionary<string, IConector> _conectores;

    public ConectorFactory()
    {
        _conectores = new Dictionary<string, IConector>(StringComparer.OrdinalIgnoreCase)
        {
            ["GestaoDesconto"] = new GestaoDescontoConector(),
            ["Generico"]       = new GenericoConector()
        };
    }

    public IConector? Obter(string aCodigo) =>
        _conectores.TryGetValue(aCodigo, out var c) ? c : null;

    public List<IConector> ObterTodos() => [.. _conectores.Values];
}
