using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class SarifExportTests
{
    private static Achado AchadoDeExemplo(string aSeveridade = "High", string? aCwe = "CWE-89") => new()
    {
        Id = 1, AlvoId = 1, Etapa = "Dast", Chave = "/api/login|usuario",
        Titulo = "Possível SQL Injection", Severidade = aSeveridade, Cwe = aCwe,
        Status = "Aberto", Ocorrencias = 3,
    };

    [Fact]
    public void GeraJsonValidoComVersao21()
    {
        var sarif = SarifExport.Gerar([AchadoDeExemplo()], "1.2.3");
        using var doc = JsonDocument.Parse(sarif);

        Assert.Equal("2.1.0", doc.RootElement.GetProperty("version").GetString());
        Assert.True(doc.RootElement.TryGetProperty("$schema", out _));
    }

    [Fact]
    public void UmResultadoPorAchado()
    {
        var sarif = SarifExport.Gerar([AchadoDeExemplo(), AchadoDeExemplo("Low", null)], "1.0.0");
        using var doc = JsonDocument.Parse(sarif);

        var resultados = doc.RootElement.GetProperty("runs")[0].GetProperty("results");
        Assert.Equal(2, resultados.GetArrayLength());
    }

    [Theory]
    [InlineData("Critical", "error")]
    [InlineData("High", "error")]
    [InlineData("Medium", "warning")]
    [InlineData("Low", "note")]
    [InlineData("Info", "note")]
    public void MapeiaSeveridadeParaNivelSarif(string aSeveridade, string aNivelEsperado)
    {
        var sarif = SarifExport.Gerar([AchadoDeExemplo(aSeveridade)], "1.0.0");
        using var doc = JsonDocument.Parse(sarif);

        var nivel = doc.RootElement.GetProperty("runs")[0].GetProperty("results")[0].GetProperty("level").GetString();
        Assert.Equal(aNivelEsperado, nivel);
    }

    [Fact]
    public void ListaVaziaGeraSarifSemResultados()
    {
        var sarif = SarifExport.Gerar([], "1.0.0");
        using var doc = JsonDocument.Parse(sarif);

        Assert.Equal(0, doc.RootElement.GetProperty("runs")[0].GetProperty("results").GetArrayLength());
    }
}
