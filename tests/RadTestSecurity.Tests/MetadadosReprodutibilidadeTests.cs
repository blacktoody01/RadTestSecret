using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class MetadadosReprodutibilidadeTests
{
    [Fact]
    public void CapturarPreencheTipoERunId()
    {
        var m = MetadadosReprodutibilidade.Capturar("Dast", 42);

        Assert.Equal("Dast", m.RunTipo);
        Assert.Equal(42, m.RunId);
        Assert.False(string.IsNullOrWhiteSpace(m.FerramentaVersao));
        Assert.False(string.IsNullOrWhiteSpace(m.CommitSha));
    }

    [Fact]
    public void CamposEspecificosDeModuloComecamNulos()
    {
        var m = MetadadosReprodutibilidade.Capturar("Carga", 1);

        Assert.Null(m.ZapVersao);
        Assert.Null(m.RulesetVersao);
        Assert.Null(m.Seed);
        Assert.Null(m.NivelAgressividade);
    }
}
