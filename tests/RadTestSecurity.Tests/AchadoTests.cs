using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class AchadoTests
{
    [Theory]
    [InlineData("SqliLab", "SQLi|GET /api/x", "SQL Injection")]
    [InlineData("Validacao", "AcessoCruzado|GET /api/clientes/9", "IDOR")]
    [InlineData("Validacao", "XssRefletido|GET /busca", "XSS")]
    [InlineData("Arquivos", "ENV|/.env", "Arquivo .env exposto")]
    [InlineData("Dast", "X-Frame-Options|http://a/b", "Header ausente")]
    public void Classificador_ConfirmaProva_E_MarcaEngine(string aEtapa, string aChave, string aTitulo)
    {
        var (cwe, confianca, _) = AchadoClassificador.Classificar(aEtapa, aChave, aTitulo);
        Assert.StartsWith("CWE-", cwe);
        Assert.NotEqual("Heuristico", confianca);
    }

    [Fact]
    public void Classificador_SqlInjection_EhCwe89Confirmado()
    {
        var (cwe, confianca, _) = AchadoClassificador.Classificar("SqliLab", "Erro|GET /p", "SQL Injection");
        Assert.Equal("CWE-89", cwe);
        Assert.Equal("Confirmado", confianca);
    }

    [Fact]
    public void FalsoPositivo_ExigeJustificativa()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => AchadoRegras.ValidarTransicao("Aberto", "FalsoPositivo", "curto"));
        Assert.Contains("caracteres", ex.Message);
    }

    [Fact]
    public void Corrigido_ComJustificativa_Passa()
    {
        AchadoRegras.ValidarTransicao("Aberto", "Corrigido", "Parametrizamos a consulta no commit abc1234");
    }

    [Fact]
    public void StatusIgual_Falha()
    {
        Assert.Throws<InvalidOperationException>(
            () => AchadoRegras.ValidarTransicao("Aberto", "Aberto", "justificativa suficientemente longa"));
    }

    [Fact]
    public void Perfil_Passivo_NaoRodaNadaQueEscreve()
    {
        Assert.True(PerfilVarredura.Permite("Passivo", "Arquivos"));
        Assert.False(PerfilVarredura.Permite("Passivo", "Validacao"));
        Assert.False(PerfilVarredura.Permite("Passivo", "SqliLab"));
        Assert.False(PerfilVarredura.Permite("Passivo", "Carga"));
        Assert.True(PerfilVarredura.Permite("Completo", "Carga"));
    }
}
