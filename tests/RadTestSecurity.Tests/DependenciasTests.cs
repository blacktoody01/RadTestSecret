using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using RadTestSecurity.Api.Arquivos;
using RadTestSecurity.Api.Checks;

namespace RadTestSecurity.Tests;

public class DependenciasTests
{
    [Fact]
    public void Le_csproj_e_ignora_versao_variavel_ou_faixa()
    {
        var csproj = """
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <ItemGroup>
                <PackageReference Include="Dapper" Version="2.1.79" />
                <PackageReference Include="Newtonsoft.Json"><Version>12.0.1</Version></PackageReference>
                <PackageReference Include="X" Version="$(XVersion)" />
                <PackageReference Include="Y" Version="[1.0,2.0)" />
                <PackageReference Include="Z" />
              </ItemGroup>
            </Project>
            """;
        var pacotes = Dependencias.LerManifesto("src/Api/Api.csproj", csproj);
        Assert.Equal(["Dapper@2.1.79", "Newtonsoft.Json@12.0.1"], pacotes.Select(p => $"{p.Nome}@{p.Versao}"));
        Assert.All(pacotes, p => Assert.Equal("NuGet", p.Ecossistema));
    }

    [Fact]
    public void Le_package_lock_v3_incluindo_aninhados_e_pulando_links()
    {
        var lockJson = """
            {
              "lockfileVersion": 3,
              "packages": {
                "": { "name": "ui", "version": "0.0.0" },
                "node_modules/axios": { "version": "1.6.0" },
                "node_modules/@babel/core": { "version": "7.23.0" },
                "node_modules/a/node_modules/semver": { "version": "5.7.1" },
                "node_modules/local": { "resolved": "../local", "link": true }
              }
            }
            """;
        var nomes = Dependencias.LerManifesto("ui/package-lock.json", lockJson).Select(p => $"{p.Nome}@{p.Versao}").ToList();
        Assert.Equal(["axios@1.6.0", "@babel/core@7.23.0", "semver@5.7.1"], nomes);
    }

    [Fact]
    public void Le_package_lock_v1_recursivo()
    {
        var lockJson = """{ "lockfileVersion": 1, "dependencies": { "a": { "version": "1.0.0", "dependencies": { "b": { "version": "2.0.0" } } } } }""";
        Assert.Equal(2, Dependencias.LerManifesto("package-lock.json", lockJson).Count);
    }

    [Fact]
    public void Le_packages_lock_nuget_com_transitivas()
    {
        var lockJson = """
            { "version": 1, "dependencies": { "net8.0": {
                "Dapper": { "type": "Direct", "resolved": "2.1.79" },
                "System.Text.Json": { "type": "Transitive", "resolved": "8.0.0" },
                "Outro.Projeto": { "type": "Project" } } } }
            """;
        Assert.Equal(["Dapper", "System.Text.Json"], Dependencias.LerManifesto("packages.lock.json", lockJson).Select(p => p.Nome));
    }

    [Fact]
    public void Manifesto_quebrado_nao_derruba()
    {
        Assert.Empty(Dependencias.LerManifesto("package-lock.json", "{ isso não é json"));
        Assert.Empty(Dependencias.LerManifesto("a.csproj", "<Project>"));
    }

    [Fact]
    public void Package_json_sem_lockfile_vira_achado_baixo()
    {
        var achados = Dependencias.PackageJsonSemLock(["web/package.json", "ui/package.json", "ui/package-lock.json"]);
        var a = Assert.Single(achados);
        Assert.Equal("web/package.json", a.Local);
        Assert.Equal("Low", a.Severidade);
    }

    [Fact]
    public void Interpreta_severidade_e_versao_corrigida_do_osv()
    {
        var json = JsonNode.Parse("""
            { "id": "GHSA-xxxx", "summary": "Prototype pollution", "aliases": ["CVE-2024-0001"],
              "database_specific": { "severity": "MODERATE" },
              "affected": [ { "package": { "name": "axios", "ecosystem": "npm" },
                              "ranges": [ { "type": "SEMVER", "events": [ { "introduced": "0" }, { "fixed": "1.6.8" } ] } ] } ] }
            """);
        var v = Dependencias.Interpretar("GHSA-xxxx", json, "axios")!;
        Assert.Equal("Medium", v.Severidade);
        Assert.Equal(["1.6.8"], v.Corrigidas);
        Assert.Contains("CVE-2024-0001", v.Aliases);
    }

    [Fact]
    public void Aviso_retirado_e_ignorado()
    {
        Assert.Null(Dependencias.Interpretar("X", JsonNode.Parse("""{ "id": "X", "withdrawn": "2025-01-01T00:00:00Z" }"""), "a"));
    }

    [Fact]
    public async Task Consulta_osv_gera_achado_com_cve_e_correcao()
    {
        var http = new HttpClient(new OsvFalso());
        var achados = await Dependencias.ConsultarAsync(http, "https://osv.teste",
            [new PacoteDeclarado("npm", "axios", "1.6.0", "ui/package-lock.json"),
             new PacoteDeclarado("npm", "lodash", "4.17.21", "ui/package-lock.json")], CancellationToken.None);

        var a = Assert.Single(achados);
        Assert.Equal("DEP-GHSA-1", a.RegraCodigo);
        Assert.Equal("High", a.Severidade);
        Assert.Contains("CVE-2023-45857", a.Titulo);
        Assert.Contains("1.6.8", a.ComoCorrigir);
    }

    private sealed class OsvFalso : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage aReq, CancellationToken aCt)
        {
            string corpo;
            if (aReq.RequestUri!.AbsolutePath == "/v1/querybatch")
            {
                var pedido = await aReq.Content!.ReadAsStringAsync(aCt);
                Assert.DoesNotContain("package-lock", pedido); // só nome e versão saem
                corpo = """{ "results": [ { "vulns": [ { "id": "GHSA-1" } ] }, {} ] }""";
            }
            else
            {
                corpo = """
                    { "id": "GHSA-1", "summary": "CSRF token leak", "aliases": ["CVE-2023-45857"],
                      "database_specific": { "severity": "HIGH" },
                      "affected": [ { "package": { "name": "axios" }, "ranges": [ { "events": [ { "introduced": "0" }, { "fixed": "1.6.8" } ] } ] } ] }
                    """;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(corpo, Encoding.UTF8, "application/json") };
        }
    }

    // ─── Checagem de path traversal ────────────────────────────

    [Theory]
    [InlineData("""{ "ConnectionStrings": { "Default": "Server=..." } }""", true)]
    [InlineData("root:x:0:0:root:/root:/bin/bash", true)]
    [InlineData("; for 16-bit app support\n[fonts]", true)]
    [InlineData("<html>Logging de eventos do sistema</html>", false)]
    [InlineData("""{ "Logging": { "LogLevel": {} } }""", false)]
    public void Path_traversal_so_acusa_conteudo_de_arquivo_real(string aCorpo, bool aEsperado)
    {
        Assert.Equal(aEsperado, PathTraversalCheck.ConteudoSensivel(aCorpo));
    }
}
