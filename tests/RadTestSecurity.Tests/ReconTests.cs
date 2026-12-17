using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Recon;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class ReconTests
{
    [Theory]
    [InlineData(1433, "High")]
    [InlineData(3306, "High")]
    [InlineData(6379, "High")]
    [InlineData(3389, "Medium")]
    [InlineData(22, "Low")]
    [InlineData(12345, "Low")]
    public void Porta_ClassificaSeveridade(int aPorta, string aEsperada) =>
        Assert.Equal(aEsperada, PortasConhecidas.Classificar(aPorta).Severidade);

    [Theory]
    [InlineData("Passivo", "Basico")]
    [InlineData("Seguro", "Padrao")]
    [InlineData("Completo", "Amplo")]
    public void Perfil_DefineProfundidade(string aPerfil, string aEsperada) =>
        Assert.Equal(aEsperada, ProfundidadeRecon.DoPerfil(aPerfil));

    [Fact]
    public void Perfil_Passivo_RodaRecon()
    {
        Assert.True(PerfilVarredura.Permite("Passivo", "Recon"));
        Assert.True(PerfilVarredura.Permite("Completo", "Recon"));
    }

    [Fact]
    public void AmbasAsListas_DePortas_SaoDistintasEmTamanho()
    {
        Assert.True(ScanPortas.ListaDe("Amplo").Count() > ScanPortas.ListaDe("Padrao").Count());
        Assert.Equal(21, ScanPortas.ListaDe("Padrao").First());   // Padrão = só as portas comuns
        Assert.Equal(1, ScanPortas.ListaDe("Amplo").First());     // Amplo começa varrendo a faixa 1-1024
        Assert.Contains(1433, ScanPortas.ListaDe("Amplo"));
    }
}
