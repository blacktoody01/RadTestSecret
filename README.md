# RAD RadTestSecurity

Plataforma interna RADINFO para checagem defensiva, DAST (OWASP ZAP) e testes de carga (NBomber) contra alvos autorizados.

## Stack

- **API:** ASP.NET Core 8 + Dapper + SQL Server + JWT
- **UI:** React + TypeScript + Vite + MUI + AG Grid + Recharts
- **Jobs:** `CheckJobWorker`, `DastJobWorker`, `CargaJobWorker`

## Pré-requisitos

- .NET 8 SDK
- Node.js 20+
- SQL Server local
- (Opcional) OWASP ZAP para scans DAST — ver `tools/zap/README-zap-install.md`

## Banco

Execute na ordem, no SQL Server (`sqlcmd -f 65001` para manter acentos):

1. `database/001_create_database.sql`
2. `database/002_create_tables.sql`
3. `database/003_seed_playbooks.sql`
4. `database/004_fix_admin_password.sql` (se o login do admin falhar)
5. `database/005_seed_alvo_lab.sql` (alvo local da própria API)
6. `database/006_create_validacao_inteligente.sql`
7. `database/007_create_sqli_lab.sql`
8. `database/008_create_arquivos_sensiveis.sql`
9. `database/009_create_varredura.sql`
10. `database/010_credencial_segundo_perfil.sql`
11. `database/011_check_middleware_bypass.sql`
12. `database/012_proxy_saida.sql` (proxy residencial de saída — modo de teste de rate limit por IP)
13. `database/013_alvo_modo_teste.sql`
14. `database/014_carga_status_codes.sql`
15. `database/015_create_achado.sql` (achados persistentes, dedupe e reincidência)
16. `database/016_create_recon.sql`
17. `database/017_create_exploracao.sql`
18. `database/018_create_job_queue.sql` + `database/019_job_procedures.sql` (fila de jobs persistida — substitui a fila em memória)
19. `database/020_escopo_alvo.sql` (regras de escopo/SSRF por alvo)
20. `database/021_login_lockout_e_token_version.sql` (lockout progressivo de login + revogação de JWT)
21. `database/022_data_protection_keys.sql` (chaves de cifragem no banco, não mais em `%LOCALAPPDATA%`)
22. `database/023_indices_performance.sql`
23. `database/025_achado_fingerprint.sql` (cadeia de evidência com hash — `024` é reservada, não usada)
24. `database/026_run_metadados.sql`
25. `database/027_autorizacao_escopo.sql`
26. `database/029_baseline_resposta.sql` (fidelidade A — baseline de soft-404; `028` não existe)
27. `database/030_eixos.sql` (fidelidade B — eixo de autenticação por resultado)
28. `database/031_confianca.sql` (fidelidade C — 'Suspeita' na confiança, `Achado.Situacao`)
29. `database/032_papel_evidencia.sql` (fidelidade D — papel da evidência)
30. `database/033_status_incompleto.sql` (fidelidade E — status Incompleto dos runs)
31. `database/034_conector_nome_unico.sql` (índice único em `Conector.Nome`)
32. `database/035_arquivos_evidencias.sql` (fidelidade D.3 — evidências do módulo Arquivos)

As flags `Fidelidade:*` do `appsettings.json` vêm desligadas: sem elas os módulos rodam como antes (ver `RELATORIO.md`).

Todas são idempotentes (rodar de novo não duplica nada) — seguro reexecutar a lista inteira numa base já migrada.

Crie `src/RadTestSecurity.Api/appsettings.Database.json` (arquivo local, **não versionar**) com a connection string e a chave do JWT:

```json
{
  "ConnectionStrings": { "...": "..." },
  "JwtSettings": { "SecretKey": "<64 bytes aleatórios em Base64>" }
}
```

Gere a chave no PowerShell:

```powershell
$b = New-Object byte[] 64; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

Sem a chave (ou com menos de 32 bytes) a API não sobe. Em servidor, prefira a variável de ambiente `JwtSettings__SecretKey`.

Usuário seed:

- Email: `admin@radinfo.com.br`
- Senha: a inicial não é versionada (fica só na máquina de quem instalou). Ela **só é aceita em Development**: fora dele o login é recusado até a senha ser trocada (gere o hash com `tools/hash-senha` e faça `UPDATE Usuario SET SenhaHash = '<hash>' WHERE Email = '<email>'`).

Alvo lab já cadastrado: **RAD RadTestSecurity (local)** → `http://localhost:5189`.

## Como rodar

Duplo clique em `rodar-tudo.bat` na raiz do projeto. Sobe API (`:5189`), UI (`:5173`) e, se o ZAP estiver instalado, o daemon (`:8090`). Abre o navegador em `http://localhost:5173`.

```bash
# Manual
# API (http://localhost:5189)
cd src/RadTestSecurity.Api
dotnet run --launch-profile http

# UI (http://localhost:5173) — proxy /api → 5189
cd src/rad-test-security-ui
npm install
npm run dev
```

DAST: `tools\zap\instalar-zap.bat` (como Administrador) se o ZAP ainda não estiver no PC.

## Manual

PDF com fotos de cada tela e o que cada opção faz:

`docs/Manual-RadTestSecurity.pdf`

## Módulos

| Rota | Função |
|---|---|
| `/` | Dashboard de scores e últimos jobs |
| `/alvos` | CRUD de alvos e rotas |
| `/varredura` | Varredura pré-produção: roda os módulos em sequência e dá o veredito (Aprovado / Ressalvas / Reprovado) |
| `/checkagem` | 25 controles defensivos |
| `/dast` | Scan ativo OWASP ZAP |
| `/validacao` | Validação inteligente (provas controladas) |
| `/sqli-lab` | SQL Injection Lab — prova de brechas SQLi |
| `/arquivos` | Arquivos sensíveis: .env, .git, backups e senhas no site publicado e no código |
| `/prova` | Prova no navegador (headers + GET sem token) |
| `/carga` | Perfis Fumaça / Homolog / Pico / Custom |
| `/historico` | AG Grid + comparar 2 runs + CSV |
| `/playbooks` | Controles por tipo de app |
| `/config` | Limites globais e papéis |

## Papéis

- **Viewer** — consulta
- **Analista** — inicia checagem, DAST e carga
- **Admin** — CRUD de alvos e alteração de configurações

## Arquivos Sensíveis

Procura o que não deveria estar exposto, em duas frentes:

- **Site publicado:** tenta baixar `/.env`, `/.git`, `appsettings*.json`, `web.config`, backups `.zip/.sql`, chaves e listagens de pasta; lê o JavaScript do front atrás de chaves (variáveis `VITE_`) e source maps.
- **Código:** pasta do repositório (com git, olha só o que iria para o commit e confere `.gitignore` e histórico) ou `.zip` da pasta de publicação.

Os segredos encontrados **nunca são gravados**: a evidência sai mascarada (`RAD*** (55 caracteres)`).

Para Analistas varrerem pastas, libere as raízes no `appsettings.json`:

```json
"Arquivos": { "PastasPermitidas": [ "C:\\caminho\\para\\seus\\projetos" ] }
```

Sem lista, só Admin pode apontar uma pasta (qualquer uma). O `.zip` vale para todos (máx. 200 MB; se a API estiver no IIS, ajuste também `maxAllowedContentLength`).

### Dependências vulneráveis (SCA)

Quando a varredura de arquivos olha **código** (pasta ou `.zip`), ela também lê os manifestos — `*.csproj`, `Directory.Packages.props`, `packages.lock.json`, `packages.config` e `package-lock.json` — e consulta a base pública [OSV.dev](https://osv.dev) (GitHub Advisories, NVD etc.). Cada biblioteca com falha conhecida vira um achado com a severidade do aviso e a versão que corrige, e entra no veredito da varredura.

- Só **nome e versão** dos pacotes saem da máquina, nenhum código.
- A API precisa de acesso HTTPS a `api.osv.dev`. Sem acesso, aparece o achado médio "Dependências não verificadas".
- Para desligar ou usar um espelho: `"Dependencias": { "ConsultarOsv": false, "OsvUrl": "https://..." }`.
- Dependências NuGet transitivas só são vistas se o projeto tiver `packages.lock.json` (`<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`).

### Análise do código-fonte (SAST)

Na mesma varredura de código, o analisador procura os erros que mais abrem brecha em sistemas .NET + React:

- **SQL montado com texto do usuário** (Dapper/ADO com `$"... {valor}"` ou `"..." + valor`): alto. Tabela ou filtro dinâmico (`{tabela}`, `{filtro}`) vira médio, para conferir se vem de lista fixa.
- **Controller sem `[Authorize]`** (ignorado se houver política global de autorização), `[AllowAnonymous]` em ação de negócio.
- **JWT** sem validar assinatura, validade ou emissor; **CORS** que aceita qualquer origem com credenciais.
- Desserialização com `TypeNameHandling`, hash de senha com MD5/SHA1, `Random` em código de segurança, senha em log, cookie sem `Secure`/`HttpOnly`, certificado ignorado, `Html.Raw`, `dangerouslySetInnerHTML`, `eval`, token no `localStorage`.

Pastas de teste, migrations, `dist` e arquivos gerados ficam fora.

**Semgrep (opcional).** Com o [Semgrep](https://semgrep.dev) instalado (`pip install semgrep`), ligue `"Sast": { "Semgrep": { "Habilitado": true } }` e a varredura roda também as regras da comunidade (`p/csharp`, `p/owasp-top-ten`, `p/secrets`...). Os achados entram com o prefixo `SG-`. Se o executável não for achado, aparece um aviso informativo e o resto da varredura segue.

## Teste de autorização entre usuários (IDOR)

É a falha nº 1 do OWASP API Top 10: o usuário está logado, mas a API não confere se o registro é dele, então trocar o id na URL abre dados de outro cliente.

No cadastro do alvo, preencha **Perfil A** e **Perfil B** (duas contas de teste, de preferência de empresas/clientes diferentes, cada uma com seus próprios registros). A Validação então, **só com GET**:

1. entra com os dois perfis;
2. lê as listagens (`/api/clientes`) com cada um e separa os ids que só o A enxerga;
3. abre o detalhe (`/api/clientes/{id}`) desses ids com o token do B. Se o B recebe o registro, é brecha comprovada (alto; crítico se marcado "empresas diferentes");
4. com "empresas diferentes" marcado, listagens idênticas para os dois perfis também são brecha (crítico).

As brechas entram no veredito da varredura e bloqueiam a liberação. As senhas ficam criptografadas e nunca voltam para a tela.

## Login

O `/api/auth/login` aceita 10 tentativas por minuto por IP (`Login:TentativasPorMinuto`); acima disso responde 429. A checagem API-06, quando roda contra o alvo local, gasta essa cota: aguarde 1 minuto para entrar de novo.

> **Esse é o mesmo padrão a replicar no RadFrota** (rate limit por IP no login). Só que um limite por IP cai por terra se o atacante troca de IP — é para isso que serve o modo abaixo.

## Proxy residencial de saída (testar rate limit por IP)

Rate limit por IP para força bruta de login só vale se o atacante tem um IP fixo. Com um proxy residencial, o IP de saída roda a cada conexão, então o limite por IP é contornável. Da sua estação, com um IP só, você não consegue reproduzir isso — por isso o RadTest tem um **modo proxy de saída**.

Ligue em **Configurações → Proxy residencial de saída** (só Admin):

1. Informe a **URL do proxy**. Aceita `http`, `https` e `socks5`/`socks4`:
   - **Grátis (Tor):** suba o Tor (ou o Tor Browser) e use `socks5://127.0.0.1:9050`, sem usuário/senha. Os exit nodes dão IPs diferentes — serve para provar o furo do limite por IP (mas são IPs muito conhecidos/bloqueados; não imitam um residencial discreto).
   - **Residencial pago:** `http://host:porta` do gateway do provedor + usuário e senha. A senha é gravada **cifrada** (mesmo esquema da credencial de laboratório), nunca em texto puro.
2. Ligue **"Rotear o tráfego de teste pelo proxy"** e salve.
3. Clique **"Testar (ver IP de saída)"**: o RadTest faz uma requisição pelo proxy a um eco de IP e mostra o IP visto. Clique de novo — se o IP muda, o provedor está rotacionando, e é isso que derruba o limite por IP do alvo.

Com o modo ligado, **todo o tráfego de teste contra o alvo** (checagem, validação, SQLi lab, arquivos, prova no navegador, descoberta de rotas e carga) sai pelo proxy. Então, rodando a checagem (API-06) ou a carga contra o **RadFrota num ambiente remoto autorizado**, você vê na prática se o limite por IP dele segura ou se é contornado.

Detalhes:

- Alvos em `localhost` continuam saindo **direto** (um proxy externo não alcança a sua localhost). Aponte o modo proxy para um alvo **remoto autorizado** (homolog/produção sua), não para o lab local.
- O DAST (OWASP ZAP) tem a própria cadeia de proxy upstream; este modo cobre os módulos HTTP do RadTest, não o ZAP.
- A consulta pública de dependências (OSV.dev) **não** passa pelo proxy — é lookup de vulnerabilidade, não tráfego de ataque.
- Nenhuma trava de alvo muda: Cliente continua bloqueado na varredura, só rotas marcadas são atacadas, etc.
- O eco de IP padrão é `https://api.ipify.org?format=json`; troque com `"ProxySaida": { "UrlEcoIp": "https://..." }` no `appsettings`.

**Conclusão de teste esperada:** se o RadFrota limita só por IP, com o proxy ligado as tentativas de login passam do limite sem levar 429 → a defesa é insuficiente. O reforço é somar um limite **por conta/usuário** (e, idealmente, lockout progressivo + CAPTCHA) ao limite por IP.

## Descoberta de rotas

"Descobrir rotas no ambiente" tenta, nesta ordem:

1. **Swagger/OpenAPI** (`/swagger/v1/swagger.json` e variações, ou o campo Swagger URL do alvo).
2. **JavaScript do front** — quando o Swagger está desligado ou protegido (o normal fora de Development): segue as páginas e os chunks (Next.js, Vite, CRA) e lê as chamadas para a API, com método e `{id}`. Caminhos sem `/api` explícito são confirmados com um GET comparado a um caminho inexistente; se a API responde 401 para qualquer caminho, entram como "não confirmada".

Rotas achadas no JavaScript entram **sem permissão de ataque e de carga**: revise e marque as que podem ser testadas. Chamadas feitas só no servidor (SSR) não aparecem.

O DAST ataca **só as rotas marcadas** (`PermiteAtaque`): o ZAP recebe um contexto restrito a elas e só os alertas daquele scan entram no resultado. Antes do scan:

- **Login:** se o alvo tem credencial de laboratório, o RadTest entra no alvo (rotas de login cadastradas + `/api/auth/login`, formatos `email/senha`, `email/password`, `username/password`…; para na primeira recusa 401/403 para não bloquear a conta) e o ZAP leva o token/cookie em todas as requisições — só nas URLs das rotas autorizadas. O token não é gravado nem logado. Senhas gravadas no formato antigo (bcrypt) não servem: recadastre a credencial do alvo.
- **Exemplos:** lê o contrato OpenAPI (também o Swagger protegido, já logado) e semeia cada rota com querystring e corpo JSON de exemplo, para o ZAP ter onde injetar. Sem contrato, POST/PUT/PATCH vão com `{}`. DELETE não é semeado.

## Varredura pré-produção

Roda, em sequência e contra um alvo **Dev ou Homolog** (Cliente é bloqueado): Arquivos → Checagem → Validação → SQLi Lab (só SELECT) → DAST → Carga (só Fumaça). Cada etapa usa o próprio módulo, com as mesmas travas; a que não puder rodar (sem rotas autorizadas, ZAP fora do ar) fica **Pulada** e vira ressalva.

No fim, a **política de liberação** (uma só, a "Padrão", editável pelo Admin na tela) decide o veredito:

- **Reprovado** — qualquer achado Crítico; Alto (se "Alto reprova" estiver ligado); score da checagem abaixo do mínimo; mais alertas High no DAST do que o limite; carga abortada ou com erro acima do limite.
- **Aprovado com ressalvas** — achados Médios, p95 acima do limite, etapas que não rodaram (ou reprova, se "Etapa que não rodou reprova" estiver ligado).
- **Aprovado** — nada disso.

Cada motivo mostra se é **NOVO** em relação à última varredura aprovada do mesmo alvo. O Admin pode **aceitar o risco** de um achado (justificativa obrigatória, prazo de 1 a 365 dias); a exceção vale nas próximas varreduras até vencer ou ser revogada, e tudo fica na auditoria.

## Testes

```bash
dotnet test tests/RadTestSecurity.Tests
```

Se a API estiver rodando (arquivo `.exe` travado), use `-o` para outra pasta de saída.

## Filas

As filas dos workers ficam persistidas em `dbo.Job` (não mais em memória): cada worker reserva job por lease e, se a API cair no meio de um processamento, qualquer instância devolve o job com lease vencido à fila em até 60s — não precisa ser a mesma instância que começou. Ao subir, a API só marca como **Erro** execuções órfãs de antes dessa migração (sem `Job` correspondente); o resto fica por conta do lease. Numa segunda instância apontando para o mesmo banco, ambas podem processar a mesma fila sem duplicar trabalho; para desligar a reconciliação na subida, `Filas__RecuperarNaSubida=false`.
