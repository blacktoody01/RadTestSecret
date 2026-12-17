using RadTestSecurity.Api.Arquivos;

namespace RadTestSecurity.Tests;

public class AnaliseCodigoTests
{
    private static List<string> Codigos(string aCaminho, string aTexto)
    {
        var a = new AnalisadorCodigo();
        a.Analisar(aCaminho, aTexto);
        return a.Resultado().Select(x => x.RegraCodigo).ToList();
    }

    // ─── SQL injection ──────────────────────────────────────────

    [Fact]
    public void Dapper_com_interpolacao_de_valor_do_usuario_e_alto()
    {
        var cs = """
            public Task<Cliente?> Buscar(string nome) =>
                _conn.QueryFirstOrDefaultAsync<Cliente>($"SELECT * FROM Cliente WHERE Nome = '{nome}'");
            """;
        var a = new AnalisadorCodigo();
        a.Analisar("src/Repo/ClienteRepo.cs", cs);
        var achado = Assert.Single(a.Resultado());
        Assert.Equal("SAST-SQL-INTERPOLADO", achado.RegraCodigo);
        Assert.Equal("High", achado.Severidade);
        Assert.Equal("src/Repo/ClienteRepo.cs:2", achado.Local);
        Assert.Contains("{nome}", achado.PorQue);
    }

    [Fact]
    public void Sql_concatenado_e_alto()
    {
        var cs = """
            var sql = "SELECT * FROM Pedido WHERE ClienteId = " + clienteId;
            var outro = "DELETE FROM Item WHERE Id = " + id + " AND Ativo = 1";
            """;
        Assert.Equal(["SAST-SQL-CONCATENADO", "SAST-SQL-CONCATENADO"], Codigos("Repo.cs", cs));
    }

    [Fact]
    public void Sql_verbatim_e_raw_interpolados_sao_detectados()
    {
        var cs = "var a = $@\"UPDATE Produto SET Preco = {dto.Preco}\nWHERE Id = {dto.Id}\";\n" +
                 "var b = $\"\"\"\n    SELECT Id FROM Usuario WHERE Email = '{email}'\n    \"\"\";";
        Assert.Equal(2, Codigos("Repo.cs", cs).Count(c => c == "SAST-SQL-INTERPOLADO"));
    }

    [Fact]
    public void Sql_parametrizado_nao_e_acusado()
    {
        var cs = """
            await conn.QueryAsync<Cliente>("SELECT * FROM Cliente WHERE Nome = @Nome", new { Nome = nome });
            var sql = $"SELECT * FROM Cliente WHERE Id = @Id";   // sem buracos
            var log = $"Cliente {nome} selecionado da lista";      // não é SQL
            var t = $"SELECT * FROM {nameof(Cliente)} WHERE Id = @Id";
            """;
        Assert.Empty(Codigos("Repo.cs", cs));
    }

    [Fact]
    public void Tabela_ou_filtro_dinamico_e_medio_para_conferir()
    {
        var cs = """var sql = $"SELECT Status FROM {tabela} WHERE Id = @Id {filtro}";""";
        var a = new AnalisadorCodigo();
        a.Analisar("Repo.cs", cs);
        var x = Assert.Single(a.Resultado());
        Assert.Equal(("SAST-SQL-FRAGMENTO", "Medium"), (x.RegraCodigo, x.Severidade));
    }

    [Fact]
    public void Ef_interpolated_e_seguro()
    {
        var cs = """var r = db.Clientes.FromSqlInterpolated($"SELECT * FROM Cliente WHERE Nome = {nome}");""";
        Assert.Empty(Codigos("Repo.cs", cs));
    }

    [Fact]
    public void Template_string_sql_no_node_e_detectado()
    {
        var ts = "const r = await pool.query(`SELECT * FROM users WHERE email = '${req.body.email}'`);";
        Assert.Equal(["SAST-SQL-INTERPOLADO"], Codigos("api/users.ts", ts));
    }

    [Fact]
    public void Comentario_e_arquivo_de_teste_sao_ignorados()
    {
        Assert.Empty(Codigos("Repo.cs", """// var sql = $"SELECT * FROM X WHERE Nome = '{nome}'";"""));
        Assert.Empty(Codigos("tests/Api.Tests/SqlTests.cs", """var sql = $"SELECT * FROM X WHERE Nome = '{nome}'";"""));
    }

    // ─── Autorização ────────────────────────────────────────────

    private const string ControllerAberto = """
        [ApiController]
        [Route("api/clientes")]
        public class ClientesController(IClienteService s) : ControllerBase
        {
            [HttpGet("{id:int}")]
            public IActionResult Buscar(int id) => Ok();

            [HttpDelete("{id:int}")]
            [Authorize(Roles = "Admin")]
            public IActionResult Excluir(int id) => Ok();
        }
        """;

    [Fact]
    public void Controller_sem_authorize_e_acusado_com_contagem()
    {
        var a = new AnalisadorCodigo();
        a.Analisar("Controllers/ClientesController.cs", ControllerAberto);
        var x = Assert.Single(a.Resultado());
        Assert.Equal("SAST-SEMAUTH", x.RegraCodigo);
        Assert.Contains("1 de 2", x.Titulo);
    }

    [Fact]
    public void Politica_global_de_autorizacao_cancela_o_achado()
    {
        var a = new AnalisadorCodigo();
        a.Analisar("Controllers/ClientesController.cs", ControllerAberto);
        a.Analisar("Program.cs", "builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());");
        Assert.Empty(a.Resultado());
    }

    [Fact]
    public void Controller_com_authorize_na_classe_ou_de_login_nao_e_acusado()
    {
        Assert.Empty(Codigos("C.cs", "[Authorize]\npublic class PedidosController : ControllerBase\n{\n    [HttpGet]\n    public IActionResult L() => Ok();\n}"));
        Assert.Empty(Codigos("C.cs", "public class AuthController : ControllerBase\n{\n    [HttpPost(\"login\")]\n    public IActionResult L() => Ok();\n}"));
    }

    [Fact]
    public void Authorize_depois_do_http_tambem_conta()
    {
        var corpo = "\n    [HttpGet(\"{id}\")]\n    [Authorize]\n    public IActionResult A(int id) => Ok();\n    [AllowAnonymous]\n    [HttpGet(\"x\")]\n    public IActionResult B() => Ok();\n";
        Assert.Equal(2, AnalisadorCodigo.ContarAcoesMarcadas(corpo));
    }

    // ─── Outras regras ──────────────────────────────────────────

    [Theory]
    [InlineData("Program.cs", "o.TokenValidationParameters = new() { ValidateIssuerSigningKey = false };", "SAST-JWT-ASSINATURA")]
    [InlineData("Program.cs", "ValidateLifetime = false,", "SAST-JWT-VALIDADE")]
    [InlineData("Program.cs", "policy.SetIsOriginAllowed(_ => true).AllowCredentials();", "SAST-CORS-QUALQUER")]
    [InlineData("Json.cs", "var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };", "SAST-DESSERIALIZACAO")]
    [InlineData("Auth.cs", "var hash = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(senha));", "SAST-HASH-SENHA")]
    [InlineData("Auth.cs", "var codigoVerificacao = new Random().Next(100000, 999999);", "SAST-RANDOM")]
    [InlineData("Program.cs", "app.UseDeveloperExceptionPage();", "SAST-DEVEXCEPTION")]
    [InlineData("Tela.tsx", "<div dangerouslySetInnerHTML={{ __html: comentario }} />", "SAST-XSS")]
    [InlineData("api.ts", "localStorage.setItem('token', data.token);", "SAST-TOKEN-STORAGE")]
    [InlineData("Login.cs", "_logger.LogInformation(\"Login {U} {S}\", usuario, senha);", "SAST-LOG-SENHA")]
    public void Regras_de_linha(string aArquivo, string aLinha, string aEsperado)
    {
        Assert.Contains(aEsperado, Codigos(aArquivo, aLinha));
    }

    [Theory]
    [InlineData("Program.cs", "if (app.Environment.IsDevelopment())\n{\n    app.UseDeveloperExceptionPage();\n}")]
    [InlineData("Auth.cs", "var hash = SHA256.HashData(bytesDoArquivo);")]
    [InlineData("Login.cs", "_logger.LogWarning(\"Senha incorreta para {Email}\", email);")]
    [InlineData("Tela.tsx", "const texto = 'use dangerouslySetInnerHTML com cuidado';")]
    [InlineData("Tela.tsx", "el.textContent = comentario;")]
    public void Codigo_seguro_nao_dispara(string aArquivo, string aCodigo)
    {
        Assert.Empty(Codigos(aArquivo, aCodigo));
    }

    // ─── Semgrep ────────────────────────────────────────────────

    [Fact]
    public void Interpreta_saida_json_do_semgrep()
    {
        var json = """
            { "results": [
              { "check_id": "csharp.lang.security.sqli.csharp-sqli.csharp-sqli",
                "path": "C:\\repo\\src\\Repo.cs", "start": { "line": 42 },
                "extra": { "message": "Detected a formatted string in a SQL statement. This could lead to SQL injection.",
                           "severity": "ERROR", "lines": "requires login",
                           "metadata": { "confidence": "HIGH", "cwe": ["CWE-89: SQL Injection"], "references": ["https://owasp.org/x"] } } },
              { "check_id": "x.y.weak", "path": "web/a.ts", "start": { "line": 3 },
                "extra": { "message": "Weak thing", "severity": "WARNING", "lines": "foo()", "metadata": { "confidence": "LOW" } } }
            ], "errors": [] }
            """;
        var achados = Semgrep.Interpretar(json, @"C:\repo");
        Assert.Equal(2, achados.Count);
        Assert.Equal(("SG-csharp-sqli", "High", "src/Repo.cs:42"), (achados[0].RegraCodigo, achados[0].Severidade, achados[0].Local));
        Assert.Null(achados[0].Evidencia);
        Assert.Contains("CWE-89", achados[0].PorQue);
        Assert.Equal("Low", achados[1].Severidade);
    }
}
