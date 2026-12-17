using RadTestSecurity.Api.Validacao;

namespace RadTestSecurity.Tests;

public class LeituraExpostaTests
{
    private const string ConexaoBanco =
        """{"liberada":true,"servidor":"SRV-SQL-01.PROD","autenticacao":"SqlServer","usuario":"sa","temSenha":true,"senha":"Sup3rS3cr3t!","bancos":["Distech","JGM","ProAgro"],"padrao":"RADAGRO"}""";

    [Fact]
    public void Lista_os_campos_e_classifica_o_que_e_sensivel()
    {
        var l = LeituraExposta.Analisar(ConexaoBanco, "application/json");

        Assert.Equal("JSON", l.Formato);
        Assert.Equal(LeituraExposta.Infra, l.Campos.Single(c => c.Caminho == "servidor").Categoria);
        Assert.Equal(LeituraExposta.Infra, l.Campos.Single(c => c.Caminho == "usuario").Categoria);
        Assert.Equal(LeituraExposta.Segredo, l.Campos.Single(c => c.Caminho == "senha").Categoria);
        Assert.Equal(LeituraExposta.Infra, l.Campos.Single(c => c.Caminho == "bancos").Categoria);
        Assert.Equal("lista (3 itens)", l.Campos.Single(c => c.Caminho == "bancos").Tipo);
        // booleano é só indicador, não o segredo
        Assert.Equal(LeituraExposta.Dado, l.Campos.Single(c => c.Caminho == "temSenha").Categoria);
        Assert.Equal("true", l.Campos.Single(c => c.Caminho == "temSenha").Amostra);
    }

    [Fact]
    public void Segredo_nunca_aparece_na_evidencia()
    {
        var l = LeituraExposta.Analisar(ConexaoBanco, "application/json");
        var evidencia = LeituraExposta.MontarEvidencia("GET", "https://app.x/api/conexao-banco", 200, "application/json", l);

        Assert.DoesNotContain("Sup3rS3cr3t", evidencia);
        Assert.DoesNotContain("SRV-SQL-01", evidencia);
        Assert.Contains("SRV*** (15 caracteres)", evidencia);
        Assert.Contains("[SEGREDO]", evidencia);
        Assert.Contains("sem header Authorization", evidencia);
        Assert.Contains("curl -i -X GET \"https://app.x/api/conexao-banco\"", evidencia);
        Assert.Contains("\"autenticacao\": \"SqlServer\"", evidencia);
    }

    [Fact]
    public void Lista_de_registros_mostra_quantidade_e_amostra_mascarada()
    {
        var corpo = """[{"id":1,"nome":"Ana","email":"ana@x.com.br","cpf":"123.456.789-09"},{"id":2,"nome":"Bia","email":"bia@x.com","cpf":"98765432100"},{"id":3,"nome":"C","email":"c@x.com","cpf":"1"},{"id":4,"nome":"D","email":"d@x.com","cpf":"2"}]""";
        var l = LeituraExposta.Analisar(corpo);

        Assert.Equal(4, l.Registros);
        Assert.Equal(LeituraExposta.Pessoal, l.Campos.Single(c => c.Caminho == "[].email").Categoria);
        Assert.Equal(LeituraExposta.Pessoal, l.Campos.Single(c => c.Caminho == "[].cpf").Categoria);
        Assert.DoesNotContain("ana@x.com.br", l.CorpoMascarado);
        Assert.DoesNotContain("123.456.789-09", l.CorpoMascarado);
        Assert.Contains("mais 1 registro", l.CorpoMascarado);

        var detalhe = LeituraExposta.MontarDetalhe("GET", "/api/clientes", 200, l);
        Assert.Contains("4 registro(s)", detalhe);
        Assert.Contains("Dado pessoal: [].email, [].cpf", detalhe);
        Assert.Contains("LGPD", LeituraExposta.MontarRecomendacao(l));
    }

    [Theory]
    [InlineData("Server=db01;Database=X;User Id=sa;Password=abc123;", "abc123")]
    [InlineData("<b>token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.assinatura</b>", "eyJzdWIiOiIxIn0")]
    [InlineData("contato fulano@empresa.com.br", "fulano@empresa")]
    public void Texto_livre_tem_segredo_mascarado(string aTexto, string aNaoPodeAparecer) =>
        Assert.DoesNotContain(aNaoPodeAparecer, LeituraExposta.MascararTexto(aTexto, 500));

    [Fact]
    public void Valor_com_cara_de_connection_string_vira_segredo_mesmo_com_nome_inocente() =>
        Assert.Equal(LeituraExposta.Segredo, LeituraExposta.Classificar("valor", "Server=x;Password=y"));
}
