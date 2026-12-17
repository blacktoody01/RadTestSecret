using Dapper;
using Microsoft.Data.SqlClient;

var cs = Environment.GetEnvironmentVariable("RADTEST_CONNECTION_STRING") ?? throw new InvalidOperationException("Defina a variável de ambiente RADTEST_CONNECTION_STRING.");
using var conn = new SqlConnection(cs);
conn.Open();

await conn.ExecuteAsync("""
    UPDATE Playbook SET Nome = @Nome, Descricao = @Descricao WHERE Id = @Id
    """, new[]
{
    new { Id = 1, Nome = "API ASP.NET Core (RAD Padrão)",
        Descricao = "Playbook completo para APIs ASP.NET Core 8 com JWT, health em /health, deploy no IIS." },
    new { Id = 2, Nome = "Front Estático IIS (Next.js export)",
        Descricao = "Playbook para aplicações front-end exportadas estaticamente no IIS (sem SSR)." },
    new { Id = 3, Nome = "Aplicação Genérica",
        Descricao = "Playbook básico para qualquer aplicação web: transport, auth, health." },
});

await conn.ExecuteAsync("""
    UPDATE Conector SET Nome = @Nome, Descricao = @Descricao WHERE Id = @Id
    """, new[]
{
    new { Id = 1, Nome = "RAD Gestão de Descontos",
        Descricao = "Conector para a aplicação RAD Gestão de Descontos: Next.js estático + ASP.NET Core 8 API no IIS" },
    new { Id = 2, Nome = "Conector Genérico",
        Descricao = "Conector genérico para qualquer aplicação web: health + URLs informadas pelo time" },
});

await conn.ExecuteAsync("UPDATE Configuracao SET Descricao = @Descricao WHERE Chave = @Chave", new[]
{
    new { Chave = "Carga.VusMaximoGlobal", Descricao = "Número máximo de VUs em qualquer run de carga" },
    new { Chave = "Carga.RpsMaximoGlobal", Descricao = "RPS máximo global (teto de segurança)" },
    new { Chave = "Carga.LimiarAbortErroPerc", Descricao = "Taxa de erro % para abortar run automaticamente" },
    new { Chave = "Dast.ZapPorta", Descricao = "Porta do daemon OWASP ZAP" },
    new { Chave = "Dast.ZapHost", Descricao = "Host do daemon OWASP ZAP" },
    new { Chave = "Dast.TimeoutSegundos", Descricao = "Timeout máximo de um scan DAST" },
    new { Chave = "Auth.JwtExpMinutos", Descricao = "Expiração do JWT em minutos (8h)" },
    new { Chave = "Sistema.Versao", Descricao = "Versão atual do RadTestSecurity" },
});

await conn.ExecuteAsync("""
    UPDATE PlaybookControle SET Nome = @Nome, Descricao = @Descricao WHERE Id = @Id
    """, new[]
{
    new { Id = 1,  Nome = "HTTPS obrigatório",        Descricao = "URL com https:// responde 200. Certificado válido." },
    new { Id = 2,  Nome = "Certificado TLS válido",   Descricao = "Cert não expirado, emitido por CA reconhecida." },
    new { Id = 3,  Nome = "Redirect HTTP→HTTPS",      Descricao = "http:// redireciona 301/302 para https://." },
    new { Id = 4,  Nome = "X-Content-Type-Options",   Descricao = "Header presente com valor nosniff." },
    new { Id = 5,  Nome = "X-Frame-Options",          Descricao = "Presente ou CSP com frame-ancestors configurado." },
    new { Id = 6,  Nome = "Referrer-Policy",          Descricao = "Header presente com política defensiva." },
    new { Id = 7,  Nome = "Content-Security-Policy",  Descricao = "CSP presente; aviso se unsafe-inline irrestrito." },
    new { Id = 8,  Nome = "HSTS",                     Descricao = "Strict-Transport-Security em ambientes Homolog/Cliente." },
    new { Id = 9,  Nome = "Stack oculto",             Descricao = "X-Powered-By ausente ou genérico em produção." },
    new { Id = 10, Nome = "CORS seguro",              Descricao = "Allow-Origin * = aviso; * + credentials = falha." },
    new { Id = 11, Nome = "Health anônimo",           Descricao = "GET /health → 200 sem token (padrão RAD obrigatório)." },
    new { Id = 12, Nome = "Rotas exigem JWT",         Descricao = "GET /api/recurso sem token → 401." },
    new { Id = 13, Nome = "Token inválido → 401",     Descricao = "Token malformado → 401, não 500." },
    new { Id = 14, Nome = "Método não permitido",     Descricao = "DELETE /health → 405 ou 404, não 500." },
    new { Id = 15, Nome = "Body inválido → 400",      Descricao = "JSON quebrado → 400, sem stack trace no body." },
    new { Id = 16, Nome = "Rate limit documentado",   Descricao = "Se declarado, verifica resposta 429 controlada." },
    new { Id = 17, Nome = "Path traversal rejeitado", Descricao = "../ em path → 400/404, não 200 ou 500." },
    new { Id = 18, Nome = "Redirect para login",      Descricao = "Rota autenticada sem cookie → redirect para /login." },
    new { Id = 19, Nome = "Storage de token",         Descricao = "Aviso se localStorage (padrão RAD = sessionStorage)." },
    new { Id = 20, Nome = "Cache assets estáticos",   Descricao = "_next/static com Cache-Control: public, max-age adequado." },
    new { Id = 21, Nome = "Login sem enumeração",     Descricao = "401 genérico — não vaza \"usuário não existe\"." },
    new { Id = 22, Nome = "Front retorna HTML",       Descricao = "GET / → 200 HTML, não JSON da API." },
    new { Id = 23, Nome = "Pool IIS isolado",         Descricao = "Pool dedicado, 32-bit off, identity correta." },
    new { Id = 24, Nome = "appsettings não expostos", Descricao = "GET /appsettings.json → 404." },
    new { Id = 25, Nome = "Swagger não em produção",  Descricao = "GET /swagger em Cliente → 404 (aviso se 200)." },
    new { Id = 26, Nome = "X-Content-Type-Options",   Descricao = "Header nosniff presente." },
    new { Id = 27, Nome = "X-Frame-Options",          Descricao = "Clickjacking protection." },
    new { Id = 28, Nome = "Content-Security-Policy",  Descricao = "CSP presente." },
    new { Id = 29, Nome = "Stack oculto",             Descricao = "X-Powered-By ausente." },
    new { Id = 30, Nome = "Redirect para login",      Descricao = "Rota privada redireciona sem token." },
    new { Id = 31, Nome = "Cache assets estáticos",   Descricao = "Assets _next com cache adequado." },
    new { Id = 32, Nome = "Front retorna HTML",       Descricao = "GET / → 200 HTML." },
    new { Id = 33, Nome = "appsettings não expostos", Descricao = "appsettings.json não acessível via web." },
    new { Id = 34, Nome = "Swagger não em produção",  Descricao = "Swagger ausente no ambiente Cliente." },
    new { Id = 35, Nome = "HTTPS obrigatório",        Descricao = "HTTPS configurado." },
    new { Id = 36, Nome = "Certificado TLS válido",   Descricao = "Cert válido e não expirado." },
    new { Id = 37, Nome = "X-Content-Type-Options",   Descricao = "nosniff presente." },
    new { Id = 38, Nome = "CORS seguro",              Descricao = "Origem não irrestrita." },
    new { Id = 39, Nome = "Health anônimo",           Descricao = "Health endpoint acessível." },
    new { Id = 40, Nome = "Rotas exigem auth",        Descricao = "Endpoint protegido → 401." },
});

await conn.ExecuteAsync("""
    UPDATE Alvo SET Nome = N'RAD RadTestSecurity (local)' WHERE CodigoInterno = 'RAD-RTS-DEV'
    """);

Console.WriteLine("Textos com acento corrigidos no SQL Server.");
Console.WriteLine("Playbooks:");
foreach (var p in await conn.QueryAsync<(int Id, string Nome)>("SELECT Id, Nome FROM Playbook ORDER BY Id"))
    Console.WriteLine($"  {p.Id} {p.Nome}");
