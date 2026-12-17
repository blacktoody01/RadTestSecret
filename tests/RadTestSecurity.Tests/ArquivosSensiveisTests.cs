using System.IO.Compression;
using System.Text;
using RadTestSecurity.Api.Arquivos;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

// Os "segredos" de teste são montados por concatenação para que a própria
// varredura de arquivos não acuse este arquivo quando rodar neste repositório.
public class MascaraTests
{
    [Fact]
    public void Ocultar_valor_longo_mostra_so_3_caracteres_e_tamanho()
    {
        var segredo = "RAD-" + "SuperSecreto-2024";
        Assert.Equal("RAD*** (21 caracteres)", Mascara.Ocultar(segredo));
    }

    [Fact]
    public void Ocultar_valor_curto_nao_mostra_nada()
    {
        Assert.Equal("***", Mascara.Ocultar("abc123"));
    }

    [Theory]
    [InlineData("changeme")]
    [InlineData("${DB_PASSWORD}")]
    [InlineData("<sua-senha>")]
    [InlineData("xxxxxx")]
    [InlineData("your-api-key")]
    [InlineData("{{ secret }}")]
    public void Placeholders_nao_sao_segredos(string aValor) =>
        Assert.True(Mascara.EhPlaceholder(aValor));

    [Theory]
    [InlineData("Rad@2024!x")]
    [InlineData("RAD-RadTestSecurity-JWT-SecretKey-2024-MudarEmProducao!")]
    public void Valores_reais_nao_sao_placeholders(string aValor) =>
        Assert.False(Mascara.EhPlaceholder(aValor));
}

public class RegrasConteudoTests
{
    private static readonly string SenhaFake = "Pa" + "ss#2024real";

    [Fact]
    public void Senha_em_string_de_conexao_e_critica_e_sai_mascarada()
    {
        var texto = "{ \"ConnectionStrings\": { \"Default\": \"Server=sql01;Database=Rad;User Id=sa;Pass" + "word=" + SenhaFake + ";\" } }";

        var achados = RegrasConteudo.Analisar("src/Api/appsettings.json", texto, "Codigo");

        var achado = Assert.Single(achados, a => a.RegraCodigo == "COD-CONNSTR");
        Assert.Equal("Critical", achado.Severidade);
        Assert.Equal("src/Api/appsettings.json:1", achado.Local);
        Assert.DoesNotContain(SenhaFake, achado.Evidencia);
        Assert.Contains("Pas***", achado.Evidencia);
    }

    [Fact]
    public void Integrated_security_nao_e_achado()
    {
        var texto = "\"Default\": \"Server=localhost\\\\SQL;Database=Rad;Integrated Security=true;TrustServerCertificate=true;\"";
        Assert.DoesNotContain(RegrasConteudo.Analisar("appsettings.Database.json", texto, "Codigo"), a => a.RegraCodigo == "COD-CONNSTR");
    }

    [Fact]
    public void Chave_jwt_no_appsettings_e_achada()
    {
        var texto = "\"JwtSettings\": {\n  \"Secret" + "Key\": \"RAD-RadTestSecurity-JWT-SecretKey-2024-MudarEmProducao!\"\n}";
        var achado = Assert.Single(RegrasConteudo.Analisar("appsettings.json", texto, "Codigo"));
        Assert.Equal("COD-JSONSEGREDO", achado.RegraCodigo);
        Assert.Equal("High", achado.Severidade);
        Assert.EndsWith(":2", achado.Local);
    }

    [Fact]
    public void Placeholder_e_texto_com_espaco_no_json_sao_ignorados()
    {
        var texto = "\"Secret" + "Key\": \"${JWT_SECRET}\",\n\"Pass" + "word\": \"Digite sua senha aqui\"";
        Assert.Empty(RegrasConteudo.Analisar("appsettings.json", texto, "Codigo"));
    }

    [Fact]
    public void Arquivo_env_com_senha_real_e_achado_e_exemplo_nao()
    {
        var real = "DB_HOST=sql01\nDB_PASS" + "WORD=" + SenhaFake + "\n";
        var exemplo = "DB_HOST=sql01\nDB_PASS" + "WORD=changeme\n";

        Assert.Contains(RegrasConteudo.Analisar(".env", real, "Codigo"), a => a.RegraCodigo == "COD-ENVSEGREDO");
        Assert.Empty(RegrasConteudo.Analisar(".env.example", exemplo, "Codigo"));
    }

    [Fact]
    public void Senha_chumbada_no_codigo_e_achada_mas_mensagem_de_erro_nao()
    {
        var chumbada = "var sen" + "ha = \"" + SenhaFake + "\";";
        var mensagem = "var sen" + "haInvalida = \"Senha inválida, tente de novo\";";

        Assert.Single(RegrasConteudo.Analisar("Services/Login.cs", chumbada, "Codigo"), a => a.RegraCodigo == "COD-CODIGOSENHA");
        Assert.Empty(RegrasConteudo.Analisar("Services/Login.cs", mensagem, "Codigo"));
    }

    [Fact]
    public void Tokens_conhecidos_sao_achados_em_qualquer_arquivo()
    {
        var aws = "AKIA" + "ABCDEFGHIJKLMNOP";
        var gh = "ghp_" + new string('a', 36);
        var chave = "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIE...";

        Assert.Contains(RegrasConteudo.Analisar("deploy.txt", $"key={aws}", "Codigo"), a => a.RegraCodigo == "COD-AWS");
        Assert.Contains(RegrasConteudo.Analisar("README.md", $"token {gh}", "Codigo"), a => a.RegraCodigo == "COD-GITHUB");
        Assert.Contains(RegrasConteudo.Analisar("certs/server.txt", chave, "Codigo"), a => a.RegraCodigo == "COD-PRIVKEY");
    }

    [Fact]
    public void Segredo_no_bundle_do_vite_e_achado()
    {
        var bundle = "const e={BASE_URL:\"/\",MODE:\"production\",VITE_API_" + "KEY:\"" + SenhaFake + "\"};fetch(e.VITE_API_KEY)";
        var achados = RegrasConteudo.Analisar("assets/index-abc.js", bundle, "Site", "http://x/assets/index-abc.js", RegrasConteudo.RegrasBundleJs);
        Assert.Contains(achados, a => a.RegraCodigo == "COD-CODIGOSENHA");
        Assert.All(achados, a => Assert.DoesNotContain(SenhaFake, a.Evidencia));
    }

    [Fact]
    public void Web_config_em_development_e_achado()
    {
        var xml = "<environmentVariable name=\"ASPNETCORE_ENVIRONMENT\" value=\"Development\" />";
        Assert.Contains(RegrasConteudo.Analisar("publish/web.config", xml, "Codigo"), a => a.RegraCodigo == "COD-WEBDEVENV");
    }
}

public class RegrasNomeTests
{
    [Theory]
    [InlineData(".env", "Critical")]
    [InlineData("src/front/.env.production", "Critical")]
    [InlineData("certs/site.pfx", "Critical")]
    [InlineData("home/.ssh/id_rsa", "Critical")]
    [InlineData("backup/dump_2024.sql", "High")]
    [InlineData("src/Api/appsettings.Database.json", "High")]
    public void Arquivos_proibidos_no_repositorio(string aCaminho, string aSeveridade)
    {
        var achado = Assert.Single(RegrasNome.Avaliar(aCaminho, ContextoCodigo.Repositorio));
        Assert.Equal(aSeveridade, achado.Severidade);
    }

    [Theory]
    [InlineData(".env.example")]
    [InlineData("database/002_create_tables.sql")]
    [InlineData("dist/assets/index.js.map")]
    [InlineData("src/Program.cs")]
    public void Arquivos_normais_no_repositorio(string aCaminho) =>
        Assert.Empty(RegrasNome.Avaliar(aCaminho, ContextoCodigo.Repositorio));

    [Theory]
    [InlineData("assets/index.js.map", "Medium")]
    [InlineData("scripts/002_create_tables.sql", "Medium")]
    [InlineData("site-antigo.zip", "Medium")]
    [InlineData("appsettings.Development.json", "Low")]
    public void Arquivos_que_nao_deveriam_ir_no_pacote(string aCaminho, string aSeveridade)
    {
        var achado = Assert.Single(RegrasNome.Avaliar(aCaminho, ContextoCodigo.Pacote));
        Assert.Equal(aSeveridade, achado.Severidade);
    }
}

public class SondasSiteTests
{
    private static RespostaSonda Resp(int aStatus, string aTexto, string? aTipo = "text/plain") =>
        new(aStatus, aTipo, Encoding.UTF8.GetBytes(aTexto));

    private static Sonda SondaEnv => SondasSite.Sondas.First(s => s.Caminho == "/.env");

    [Fact]
    public void Env_exposto_de_verdade()
    {
        var baseline = Resp(404, "Not Found");
        Assert.True(SondasSite.EstaExposto(SondaEnv, Resp(200, "DB_HOST=x\nJWT_SECRET=y\n"), baseline));
    }

    [Fact]
    public void Index_html_do_react_nao_e_env()
    {
        var html = "<!doctype html><html><body><div id=\"root\"></div></body></html>";
        Assert.False(SondasSite.EstaExposto(SondaEnv, Resp(200, html, "text/html"), Resp(200, html, "text/html")));
    }

    [Fact]
    public void Resposta_igual_a_pagina_padrao_e_descartada()
    {
        // Servidor que devolve 200 com o mesmo texto para qualquer caminho
        var padrao = Resp(200, "A=1 pagina padrao do servidor para qualquer caminho");
        Assert.False(SondasSite.EstaExposto(SondaEnv, Resp(200, "A=1 pagina padrao do servidor para qualquer caminho"), padrao));
    }

    [Fact]
    public void Git_head_exposto()
    {
        var sonda = SondasSite.Sondas.First(s => s.Caminho == "/.git/HEAD");
        Assert.True(SondasSite.EstaExposto(sonda, Resp(200, "ref: refs/heads/main\n"), Resp(404, "")));
        Assert.False(SondasSite.EstaExposto(sonda, Resp(403, "Forbidden"), Resp(404, "")));
    }

    [Fact]
    public void Evidencia_do_env_lista_so_os_nomes()
    {
        var resp = Resp(200, "DB_PASSWORD=" + "naoPodeAparecer123\nJWT_SECRET=" + "outroSegredo456\n");
        var evidencia = SondasSite.Evidencia(SondaEnv, resp, []);
        Assert.Contains("DB_PASSWORD, JWT_SECRET", evidencia);
        Assert.DoesNotContain("naoPodeAparecer123", evidencia);
    }

    [Fact]
    public void Scripts_de_outros_dominios_sao_ignorados()
    {
        var html = "<script type=\"module\" src=\"/assets/index-a1.js\"></script>" +
                   "<script src=\"https://cdn.externo.com/lib.js\"></script>";
        var scripts = SondasSite.ScriptsDaPagina(new Uri("http://app.local/"), html);
        var unico = Assert.Single(scripts);
        Assert.Equal("http://app.local/assets/index-a1.js", unico.AbsoluteUri);
    }
}

public class FontesCodigoTests
{
    [Fact]
    public void Zip_e_lido_sem_extrair_e_pula_node_modules()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            Escrever(zip, "../../fora/.env", "DB_PASS" + "WORD=abcdef123");
            Escrever(zip, "node_modules/lib/index.js", "qualquer coisa");
            Escrever(zip, "wwwroot/app.js", "console.log(1)");
        }
        ms.Position = 0;
        using var leitura = new ZipArchive(ms, ZipArchiveMode.Read);

        var fontes = FontesCodigo.DoZip(leitura).ToList();

        Assert.Equal(["../../fora/.env", "wwwroot/app.js"], fontes.Select(f => f.Caminho).ToArray());
        Assert.Single(RegrasNome.Avaliar(fontes[0].Caminho, ContextoCodigo.Pacote), a => a.RegraCodigo == "NOM-ENV");
        Assert.Contains("abcdef123", FontesCodigo.LerTexto(fontes[0]));
    }

    [Fact]
    public void Arquivo_binario_nao_e_lido()
    {
        var bytes = new byte[] { 1, 2, 0, 3 };
        Assert.Null(FontesCodigo.DecodificarTexto(bytes));
    }

    private static void Escrever(ZipArchive aZip, string aNome, string aConteudo)
    {
        using var s = new StreamWriter(aZip.CreateEntry(aNome).Open());
        s.Write(aConteudo);
    }
}

public class ArquivosServiceTests
{
    [Theory]
    [InlineData(@"E:\OUTROS PROJETOS\RadFrota", @"E:\OUTROS PROJETOS", true)]
    [InlineData(@"E:\OUTROS PROJETOS", @"E:\OUTROS PROJETOS\", true)]
    [InlineData(@"E:\OUTROS PROJETOS 2\Outro", @"E:\OUTROS PROJETOS", false)]
    [InlineData(@"E:\OUTROS PROJETOS\..\Windows", @"E:\OUTROS PROJETOS", false)]
    public void Pasta_permitida(string aCaminho, string aRaiz, bool aEsperado) =>
        Assert.Equal(aEsperado, ArquivosService.DentroDe(aCaminho, aRaiz));
}

public class VereditoTests
{
    [Fact]
    public void Consolidar_remove_repetidos_e_ordena_por_gravidade()
    {
        var achados = new List<AchadoArquivo>
        {
            new() { RegraCodigo = "NOM-LOG", Local = "a.log", Severidade = "Medium" },
            new() { RegraCodigo = "NOM-ENV", Local = ".env", Severidade = "Critical" },
            new() { RegraCodigo = "NOM-ENV", Local = ".env", Severidade = "Critical" },
        };
        var finais = ArquivosWorker.Consolidar(achados);
        Assert.Equal(2, finais.Count);
        Assert.Equal("Critical", finais[0].Severidade);
    }

    [Theory]
    [InlineData(1, 0, 0, "Reprovado")]
    [InlineData(0, 1, 3, "Reprovado")]
    [InlineData(0, 0, 2, "Ressalvas")]
    [InlineData(0, 0, 0, "Aprovado")]
    public void Veredito(int aCriticos, int aAltos, int aMedios, string aEsperado) =>
        Assert.Equal(aEsperado, ArquivosWorker.Veredito(aCriticos, aAltos, aMedios));
}
