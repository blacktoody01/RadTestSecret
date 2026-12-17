using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class AgressividadeGateTests
{
    private readonly IAgressividadeGate _gate = new AgressividadeGate();

    [Fact]
    public void ClientePorPadraoEhPassivo() => Assert.Equal(PerfilVarredura.Passivo, _gate.PerfilPadrao("Cliente"));

    [Theory]
    [InlineData("Dev")]
    [InlineData("Homolog")]
    public void AmbienteNaoClientePorPadraoEhCompleto(string aAmbiente) =>
        Assert.Equal(PerfilVarredura.Completo, _gate.PerfilPadrao(aAmbiente));

    [Fact]
    public void PassivoNaoPermiteDast() => Assert.False(_gate.Permite(PerfilVarredura.Passivo, "Dast"));

    [Fact]
    public void SeguroPermiteDast() => Assert.True(_gate.Permite(PerfilVarredura.Seguro, "Dast"));

    [Fact]
    public void CompletoPermiteDast() => Assert.True(_gate.Permite(PerfilVarredura.Completo, "Dast"));

    [Fact]
    public void GateDelegaParaOMesmoPerfilVarreduraJaUsadoPorVarreduraService() =>
        Assert.Equal(PerfilVarredura.Permite(PerfilVarredura.Seguro, "SqliLab"), _gate.Permite(PerfilVarredura.Seguro, "SqliLab"));
}
