# Modo-teste de homologação (bypass de captcha + portão de versão)

Este documento é para o **dono das aplicações-alvo** (RadFrota, DashBoard etc.).
Explica o que implementar **no lado do servidor do alvo** para que o RadTest consiga
logar automaticamente em **homologação**, sem esbarrar no captcha e no portão de versão
(resposta HTTP **428 Precondition Required**) que hoje bloqueiam o login automatizado.

> **Resumo:** o alvo passa a aceitar um **header secreto** que, **apenas em homolog** e
> **apenas quando o segredo casar**, faz o servidor pular a verificação de captcha e o
> portão de versão. É um atalho de laboratório — **nunca** deve existir em produção.

---

## Como o RadTest usa isto

No RadTest, o modo-teste é configurado **por alvo**, em dois campos (texto puro,
guardados só para homolog):

- **`ModoTesteHeaderNome`** — o nome do header a enviar (ex.: `X-RadTest-ModoTeste`).
- **`ModoTesteToken`** — o segredo compartilhado com o app-alvo em homolog.

Quando ambos estão preenchidos, o `LoginAlvo.EntrarAsync` do RadTest adiciona esse header
ao `HttpClient` **antes** do login. Assim o header acompanha **tanto a requisição de login
quanto todas as requisições seguintes** — então ele passa também pelo portão 428 nas
chamadas autenticadas posteriores. O valor do token **nunca** é escrito em log pelo RadTest.

Nada precisa ser configurado no app-alvo pelo RadTest: o RadTest só manda o header.
Quem decide confiar nele é o middleware do alvo, descrito abaixo.

---

## O que implementar no app-alvo

Um **middleware** (ASP.NET Core, ou equivalente) que pula captcha + portão de versão
**somente quando TODAS estas condições forem verdadeiras**:

1. **Ambiente é homologação.** Ex.: `ASPNETCORE_ENVIRONMENT=Homolog` (ou o equivalente
   da sua stack). Fora de homolog, o middleware **não existe / não faz nada**.
2. **O header bate.** O request traz o header combinado (ex.: `X-RadTest-ModoTeste`) e o
   valor **casa com o segredo** lido de **variável de ambiente**, usando **comparação de
   tempo constante** (fixed-time), para não vazar o segredo por timing.

Só então: **pular o captcha** e **não aplicar o portão de versão (428)** para aquela request.

### Esboço (ASP.NET Core) — apenas ilustrativo

```csharp
// Program.cs / Startup — registrar APENAS em homolog
if (app.Environment.IsEnvironment("Homolog"))
{
    app.Use(async (ctx, next) =>
    {
        // Segredo vem de env var, NUNCA do código/fonte
        var segredo = Environment.GetEnvironmentVariable("RADTEST_MODOTESTE_TOKEN");
        var recebido = ctx.Request.Headers["X-RadTest-ModoTeste"].ToString();

        if (!string.IsNullOrEmpty(segredo) && !string.IsNullOrEmpty(recebido)
            && CryptographicOperations.FixedTimeEquals(
                   Encoding.UTF8.GetBytes(recebido),
                   Encoding.UTF8.GetBytes(segredo)))
        {
            // Marca a request como "modo-teste": o captcha e o portão 428
            // devem checar esta flag e NÃO bloquear.
            ctx.Items["RadTestModoTeste"] = true;

            // Auditoria obrigatória: registre CADA uso do bypass
            logger.LogWarning(
                "BYPASS modo-teste homolog usado. IP={IP} Path={Path}",
                ctx.Connection.RemoteIpAddress, ctx.Request.Path);
        }

        await next();
    });
}
```

> `FixedTimeEquals` exige arrays do mesmo tamanho; na prática, compare hashes de tamanho
> fixo (ex.: SHA-256 dos dois valores) para não revelar o comprimento do segredo e evitar
> exceção quando os tamanhos diferem.

O captcha e o portão de versão (428) devem, então, consultar `ctx.Items["RadTestModoTeste"]`
(ou equivalente) e **só** pular quando ela estiver marcada.

---

## Guardrails (obrigatórios)

- **Nunca ligar em produção.** O middleware só é registrado quando o ambiente é homolog.
  Garanta que, em produção, o código do bypass **nem sequer é registrado** no pipeline.
- **Segredo em variável de ambiente**, nunca no código, nunca commitado, nunca em
  `appsettings.json` versionado.
- **Comparação de tempo constante** (fixed-time), não `==` de string.
- **Logar cada uso do bypass** (quando a flag é marcada), com IP e rota, para auditoria.
- **Rotacionar o segredo** periodicamente e após qualquer suspeita de vazamento. Como é
  por alvo no RadTest, basta atualizar `ModoTesteToken` no alvo e a env var no app.
- **Segredo diferente por ambiente/app.** Nunca reusar o mesmo valor em produção nem
  entre apps distintas.
- **Escopo mínimo.** O bypass pula **apenas** captcha e portão de versão. Não deve
  conceder sessão sem credencial: o login normal (usuário/senha de laboratório) continua
  valendo — o modo-teste só remove os obstáculos de automação.

---

## Fluxo completo

1. No RadTest, cadastre no alvo (homolog) os campos `ModoTesteHeaderNome`
   (ex.: `X-RadTest-ModoTeste`) e `ModoTesteToken` (o segredo).
2. No app-alvo (homolog), defina a env var com o **mesmo** segredo e registre o middleware.
3. O RadTest envia o header no login (e nas chamadas seguintes); o alvo reconhece,
   pula captcha + 428, e o login com a credencial de laboratório conclui normalmente.
4. O RadTest obtém a sessão autenticada e segue com os testes (SQLi Lab, DAST etc.).
