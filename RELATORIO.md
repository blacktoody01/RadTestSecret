# Relatório — Roadmap de robustez (11 fases)

Implementado fase por fase, um commit por fase, na branch `main`. Todas as 11
fases do briefing foram endereçadas; algumas por completo, outras parcialmente
com a parte mais arriscada deliberadamente adiada e justificada (listado em
cada seção). `dotnet build`, `dotnet test tests/RadTestSecurity.Tests` e o
typecheck da UI (`npx tsc -b --noEmit`) ficaram verdes ao final de cada fase.
Suíte de testes: **448 → 519** (71 testes novos), todos passando.

Nenhuma das invariantes do projeto foi quebrada: alvo tipo `Cliente` continua
bloqueado/gated nas etapas ativas, DAST só ataca rota com `PermiteAtaque=1`,
segredo nunca é gravado em claro (evidência passa por `SecretMasker` antes de
qualquer persistência nova), veredito e seus limiares não mudaram, toda query
nova é parametrizada via Dapper.

## Fase 1 — Fila persistida com lease
**Completa.** `dbo.Job` (migration 018) + procedures (019) substituem os
`ConcurrentQueue` em memória dos 9 workers. `JobWorkerBase` reserva por
lease, `RecuperacaoFilasService` devolve job com lease vencido à fila a cada
60s. Lock de "1 carga ativa por alvo" via `Job_TemCargaAtiva`/`Job_Reagendar`.
- Arquivos: `Models/Job.cs`, `Repositories/JobRepository.cs`,
  `Workers/JobWorkerBase.cs`, todos os 9 workers migrados, `Program.cs`,
  `RecuperacaoFilasService.cs` reescrito.
- Pendente: teste de integração real de concorrência/lease precisa de banco
  de teste dedicado, que o projeto não tinha — coberto só o que dá pra testar
  sem banco (enums, payload JSON).

## Fase 2 — Retry, backoff e classificação de falha
**Completa.** `Services/FalhaTransiente.cs` classifica status HTTP/exceção
como transiente ou não, com backoff exponencial + jitter.

## Fase 3 — Fábrica HTTP única, escopo e teto de bytes
**Completa** (infraestrutura), **não plugada nos módulos existentes**.
`EscopoAlvo` bloqueia SSRF (loopback/privado/link-local/metadata da nuvem,
com revalidação de IP a cada redirect); `RadHttp` é o ponto único de saída
com teto de bytes e retry. Migration 020 (`AlvoHostPermitido`,
`PermitirPrivados`, `IgnorarCertificado`, `MaxBytesResposta`).
- Pendente, de propósito: trocar os `new HttpClient()` espalhados por
  Checks/Validacao/Sqli/Arquivos/Recon/Exploracao por `RadHttp` é módulo a
  módulo, cada um com lógica de domínio própria — trocar isso às pressas é
  o tipo de risco que a regra "nunca quebrar invariante" pede pra evitar.

## Fase 4 — Erros, correlação e endurecimento
**Completa.** Exception handler global (nunca vaza stack trace),
`X-Correlation-Id` ponta a ponta, headers de segurança (CSP, HSTS fora de
dev), rate limit geral por IP ("api", via `BaseController`) além do já
existente de login. Lockout progressivo (5→1min, 10→5min, 20→30min;
migration 021). Revogação de JWT via claim `tv`/`Usuario.TokenVersion`.
Workflow Gitleaks em `.github/workflows/seguranca.yml`.
- Pendente: `IncrementarTokenVersionAsync` existe no repositório mas não há
  endpoint de troca de senha/"sair de todos" pra chamá-lo ainda.

## Fase 5 — Data Protection persistente
**Completa**, com impacto operacional documentado. Chaves saem de
`%LOCALAPPDATA%` (DPAPI por máquina) e vão para `dbo.ChaveProtecaoDados`
(migration 022) — permite múltiplas instâncias/containers. Fora de
Development, exige certificado configurado ou a subida falha.
- **Atenção**: qualquer segredo já cifrado pelo chaveiro antigo (senha do
  proxy, credencial de laboratório) fica ilegível após este deploy. É
  necessário reconfigurar depois de subir esta versão.

## Fase 6 — Performance
**Parcial.** Corrigido o N+1 real encontrado em `AlvoRepository.ListarAsync`
(1 SELECT de rotas por alvo → 1 só com `IN`). `CodigoInterno` do Alvo trocou
de MAX(CAST(...)) + scan com lock SERIALIZABLE para `dbo.SeqCodigoAlvo`
(migration 023, que também indexa `AlvoRota.AlvoId`, `Achado(AlvoId,Status)`,
`AchadoArquivo.RunArquivosId`).
- Não aplicável ao código atual: projeção `UsuarioResumo` (não existe
  endpoint de listagem de usuários hoje).
- Pendente, sem evidência de necessidade real: `SqlBulkCopy` pra amostras de
  latência e table-valued parameter pra achado em lote (achados são gravados
  um a um conforme são encontrados, fluxo incremental); paginação por keyset
  (endpoints atuais usam `TOP`, não `OFFSET/FETCH`).

## Fase 7 — Fingerprint, dedupe, reteste, evidência assinada
**Parcial.** O dedupe/reincidência (`Chave`, `Ocorrencias`, `PrimeiraVez`/
`UltimaVez`, MERGE) já existia no projeto antes desta fase. Novo:
`Evidencia` com cadeia de hash (migration 025) — cada item amarrado no
anterior, editar o meio quebra a cadeia pra frente. `SecretMasker` mascara
qualquer conteúdo antes de entrar nela. `AchadoFingerprint` (hash estável de
regra+método+rota normalizada+parâmetro) disponível pra módulo novo.
- Deliberadamente não plugado: trocar a `Chave` já usada por
  Recon/Varredura/Dast pelo fingerprint novo faria todo achado existente
  "sumir" e reaparecer como novo, perdendo histórico e decisão humana
  (FalsoPositivo/Aceito) já registrada.
- Pendente: endpoint de reteste (exige plugar em cada módulo de checagem).

## Fase 8 — Metadados de reprodutibilidade
**Parcial.** `dbo.RunMetadados` (migration 026), chaveada por (RunTipo,
RunId) — o briefing assume uma tabela `Run` única que não existe (são 9
tabelas por módulo). `FerramentaVersao`/`CommitSha` são automáticos
(`MetadadosReprodutibilidade.Capturar`); plugado como exemplo em
`DastService.IniciarDastAsync`.
- Pendente: `ZapVersao` (exige mudar `ZapOrchestratorService` pra expor o
  que já consulta internamente), `Seed` (só faz sentido pra quem usa
  aleatoriedade controlada), plugar nos outros 8 módulos.

## Fase 9 — Nível de agressividade
**Completa**, e corrigiu uma lacuna real. O "nível de agressividade" já
existia como `PerfilVarredura` (Passivo/Seguro/Completo), gateando
VarreduraService/Recon/AchadoController. `IAgressividadeGate` dá a forma de
interface que o roadmap pede, delegando pro `PerfilVarredura.Permite` já
provado (sem duplicar a regra).
- **Achado e corrigido no caminho** (não estava no pedido original, mas é
  a invariante #1 do projeto): `DastService.IniciarDastAsync` não tinha
  NENHUMA checagem de ambiente/nível — diferente de Validacao (bloqueia
  Cliente) e Carga (exige confirmação). Agora, sem `Perfil` explícito, um
  alvo `Cliente` tem default `Passivo`, que não permite Dast.

## Fase 10 — Escopo declarado, exportações, módulos novos
**Parcial** — dos 6 itens do roadmap (cada um é um módulo em si), entreguei
os 2 mais contidos: `dbo.AutorizacaoEscopo` + `dbo.JanelaExecucao` (migration
027, metadado de autorização — nenhum módulo ainda consulta isso pra
bloquear execução) e exportação **SARIF 2.1.0** em
`GET /api/achados/{alvoId}/sarif`.
- Pendente, cada um merecendo revisão própria: CycloneDX SBOM (precisa
  inventariar dependências NuGet+npm de verdade), BFLA (matriz papel×
  endpoint específica deste projeto), módulo de auditoria JWT (ataque novo
  inteiro: alg=none, kid injection, aud/iss swap...), teste comparativo de
  rate limit via proxy/Tor (precisa da infraestrutura configurada), laudo
  assinado/hash-chain (mexe num fluxo — `LaudoService` — já em uso).

## Fase 11 — Estrutura, operação e qualidade
**Parcial.** `Directory.Packages.props` (versão de pacote centralizada),
`Directory.Build.props` com `TreatWarningsAsErrors` (os 2 avisos
pré-existentes viraram `NoWarn` documentado, não ignorados às cegas:
`CS9107` é o padrão proposital do `JobWorkerBase`, `SYSLIB0039` é
`AnaliseTls.cs` testando de propósito se o alvo aceita TLS velho).
`GET /health/live` e `/health/ready` (checa SQL Server). `SecretMasker.cs`
já tinha nascido na fase 7 (centralizado desde então).
- Pendente, de propósito: quebrar os 5 arquivos grandes (`ValidacaoJobWorker.cs`
  1045 linhas, `Repositories.cs` 1025, `Workers.cs` 807, `Services.cs` ~930,
  `Controllers.cs` 764 — ~4500 linhas no total) em arquivos <400 linhas é
  puro reorganizar de código com risco real de erro mecânico num volume
  desse tamanho; merece sessão própria, revisada arquivo por arquivo.
  OpenTelemetry e Docker Compose (sqlserver+api+ui+zap) também ficam
  pendentes — cada um é escopo de uma fase própria.

## Migrations criadas (018 a 027)
018 fila de jobs · 019 procedures da fila · 020 escopo do alvo (SSRF) ·
021 lockout de login + token version · 022 chaves do Data Protection ·
023 sequence do código interno + índices · 024 **não usada** (reservada pro
table-valued parameter de achado em lote, fase 6, não implementado) ·
025 evidência com cadeia de hash · 026 metadados de reprodutibilidade ·
027 autorização de escopo + janela de execução.

## O que fazer a seguir, por prioridade
1. Reiniciar a API local para rodar o código das 11 fases (não foi feito
   automaticamente nesta sessão).
2. Reconfigurar proxy de saída e credenciais de laboratório dos alvos
   (invalidadas pela fase 5).
3. Decidir se vale a pena plugar `RadHttp` (fase 3) nos módulos existentes,
   um de cada vez, com teste próprio por módulo.
4. Fase 11: dividir os 5 arquivos grandes, numa sessão dedicada só a isso.

---

# Fidelidade — blocos A a E

Especificação escrita por outra IA, implementada como veio: mesmos nomes de
arquivo, classe, migration e flag. Onde ela não batia com o código real, fiz a
adaptação mínima e anotei abaixo (seção "Divergências"). Um commit por bloco
na `main`: A `883ab81`, B `c42af81`, C `33fc1e9`, D `4de9863`, E `c3e16fa`.
Os blocos F (melhorias por módulo) e G (suíte de âncoras) ficaram fora, como o
próprio documento pede.

Suíte de testes: **519 → 581** (62 novos, em `tests/RadTestSecurity.Tests/Fidelidade/`),
todos passando. Build sem erros e sem avisos (`TreatWarningsAsErrors`).
Observação: com a API local rodando, o `dotnet build` no lugar falha porque o
`RadTestSecurity.Api.exe` em `bin/` está travado pelo processo; a verificação
foi feita compilando para uma pasta de saída separada (`-o`).

## Como ligar
Tudo vem **desligado**. A especificação cita a chave `Fidelidade:<Modulo>` nas
regras e `Fidelidade:Habilitado:<Modulo>` no bloco de configuração; as duas
valem (`Services/Fidelidade.cs`). Rodar antes as migrations 029 a 033.

| Flag | O que muda |
|---|---|
| `Arquivos` | Bloco A (sonda de baseline por run em `RunBaseline`, achado só com resposta `Real` e assinatura conferida) e bloco E (orçamento + semente) na frente Site |
| `Checks` | Bloco B (cada controle roda nos eixos Anonimo/PerfilA/PerfilB, com `NaoAplicavel` e motivo) e bloco E (orçamento, `Incompleto`) |
| `Veredito` | Bloco C: só achado `Confirmado` dispara Crítico/Alto; o resto vira ressalva "suspeita, não reproduziu" |
| `Achados` | Bloco D: achado sem Prova + Controle + Baseline grava `Suspeita` + `SemControle` |
| `Validacao`, `Sqli`, `Dast`, `Carga` | Existem no config, mas **nenhum código consulta ainda** (ver "Pendente") |

**Atenção antes de ligar `Achados`:** nenhum módulo produz hoje as três
evidências (ver D.3 abaixo). Com `Achados` ligado, todo achado vira `Suspeita`;
com `Veredito` também ligado, nenhuma varredura reprova. Ligue `Achados` só
quando os módulos emitirem Prova, Controle e Baseline.

## Bloco A — baseline de resposta e soft-404
**Feito.** `NormalizadorCorpo`, `AssinaturaConteudo` e `BaselineResposta`
(Singleton) iguais ao texto. `RespostaRadHttp` ganhou `Classificacao` (e
`ContentType`); `RadHttp` recebe o `BaselineResposta` e classifica quando
recebe o `AlvoId`. No Arquivos, com a flag ligada: a sonda
`/radtest-nao-existe-{seed:x8}` roda antes das sondas, é registrada em memória
e em `dbo.RunBaseline`, e achado só sai com `Real` + `AssinaturaConteudo.Confere`
(env, githead, zip, sql; tipo desconhecido passa). O filtro antigo
(`SondasSite.EstaExposto`) continua valendo antes da regra nova.

## Bloco B — matriz de autenticação
**Feito para a Checagem.** `ContextoSessao`/`SessaoAlvo` em `Models/ContextoSessao.cs`,
`ContextoExecucao` como no texto (sessão preguiçosa e em cache por eixo).
`RadHttp.EnviarAsync` passou a exigir `ContextoSessao` + `SessaoAlvo` e injeta
`Authorization: Bearer` ou `Cookie`. Na checagem, cada controle gera 3 linhas
(`ResultadoControle.Eixo`); eixo sem credencial, com nível Passivo ou com login
que falhou grava `NaoAplicavel` com `NaoAplicavelMotivo`, e o módulo continua.

## Bloco C — confiança e confirmação dupla
**Feito.** `ConfirmadorAchado` igual ao texto. Com `Veredito` ligado, Crítico/Alto
que não é `Confirmado` vira ressalva com "suspeita, não reproduziu", e o teto
de DAST High conta só confirmados. Gatilhos de política com `Bloqueia: true`
(score abaixo do mínimo, carga abortada, taxa de erro) **não** mudaram: são
métrica do run, não achado instável. A confiança de cada achado vem do módulo,
quando ele informa; senão, da que o `AchadoClassificador` já gravava (só
`Confirmado` conta; `Provavel`/`Heuristico` viram suspeita).

**Destino do `Provavel` (decidido em 21/12/2026):** fica `Provavel` e entra como
**ressalva, nunca reprovação**, com a justificativa própria
"provável (DAST/Fuzzing), não reproduzido" (`VereditoService.ProvavelNaoReproduzido`),
separada da "suspeita, não reproduziu" do achado instável. Escolhi esse caminho
porque `Provavel` vem de DAST e Fuzzing, cuja reprodução é da engine (ZAP/fuzzer) e
não de uma sonda que o RadTest repita; mandá-lo ao `ConfirmadorAchado` exigiria
reexecutar o ataque, o que muda carga e escopo. Só vale com `Fidelidade:Veredito`
ligado; desligado, nada muda (Provavel alto continua reprovando como antes).
Testes: `Provavel_vira_ressalva_e_nunca_reprova` (Critical/High/Medium),
`Provavel_do_fuzzing_tem_texto_proprio_e_Suspeita_mantem_o_dela`,
`Sem_a_flag_Provavel_alto_continua_reprovando_como_antes`.

## Bloco D — controle negativo obrigatório
**Regra de gravação feita; controles por módulo pendentes.**
`AchadoService.RegistrarAsync` (com `Achados`) exige Prova, Controle e Baseline
(`RegraEvidencia`, também usada pelo veredito para não divergir); grava cada
evidência com o papel, mascarada e na cadeia de hash da fase 7.
- **Pendente, D.3 (tabela de controles por módulo):** nenhum módulo produz as
  evidências ainda. O resultado de cada módulo chega à varredura pelo banco
  (tabelas de run de cada módulo), que não tem onde guardar evidência por papel;
  fazer isso é trabalho de cada módulo, que cabe no bloco F.

## Bloco E — orçamento e determinismo
**Feito para Arquivos e Checagem.** `OrcamentoRun` e `SeedRun` iguais ao texto.
O consumo é por requisição, num `DelegatingHandler` (`OrcamentoHandler`), que
também guarda o estouro quando um controle engole a exceção. Estouro → run
`Incompleto` com motivo (Arquivos grava o que achou até ali; Checagem grava uma
linha `ORCAMENTO`/`Incompleto`), etapa da varredura `Incompleto` e veredito que
nunca sai `Aprovado`. A semente do run é o próprio `RunId`.

## Divergências entre a especificação e o código (todas)
1. **Numeração das migrations:** começa em 029 como na spec; não existem 024 nem 028.
2. **`RunId BIGINT`** (spec) × `int` no código: tabela nova `RunBaseline` ficou
   BIGINT como na spec; `ContextoExecucao.RunId` é `long`; os runs continuam `int`.
3. **`RespostaHttp`** da spec é o `RespostaRadHttp` existente. O `RadHttp` não é
   usado por nenhum módulo (fase 3), então o A e o B foram plugados direto no
   cliente HTTP de cada módulo, e o `RadHttp` recebeu as mesmas regras.
4. **"Antes de cada módulo, o orquestrador chama uma sonda":** a sonda roda dentro
   do módulo Arquivos (o worker de cada módulo é quem fala com o alvo); só o
   Arquivos tem sondas por caminho onde soft-404 importa.
5. **Tabelas do 030:** `CheckagemResultado` → `ResultadoControle`; `AchadoSqli` →
   `ResultadoSqliLab`. "Situacao" do resultado é a coluna `Status`
   (`NVARCHAR(8)` alargada para 16, CHECK refeito com `NaoAplicavel` e `Incompleto`).
6. **`SessaoAlvo` duplicado:** já existia `Services.SessaoAlvo` (Cabecalho/Valor).
   O novo ficou em `Models` com o nome da spec; três arquivos ganharam um alias
   de `using` para o antigo (sem mudança de comportamento) e `SessaoHttp.Converter`
   converte um no outro.
7. **`LoginAlvo` é estático:** a spec resolve `LoginAlvo` do container e chama
   `EntrarAsync(alvoId, perfil, ct)`. Criei `ILoginAlvoPerfis`/`LoginAlvoPerfis`
   com essa forma; por baixo, o `LoginAlvo` de sempre faz o login.
8. **`NivelAgressividade` não existia:** virou um enum (Passivo/Seguro/Completo)
   derivado do `PerfilVarredura`, que continua sendo a única regra do que cada
   nível permite. Na checagem avulsa, o nível é o `PerfilPadrao` do gate
   (Cliente = Passivo, demais = Completo).
9. **`Achado.Confianca` já existia** (default `Heuristico`, CHECK em
   Confirmado/Provavel/Heuristico). O `ADD` do 031 virou no-op; o CHECK passou a
   aceitar `Suspeita`; o default não foi trocado.
10. **`Achado.Situacao` não existia** (o índice do 031 e o `SemControle` do D
    dependem dela): criada no 031, `NULL` = sem marca.
11. **Veredito em `VarreduraService`:** o cálculo real é `VereditoService.Avaliar`
    (`Varredura/Veredito.cs`), chamado pelo `VarreduraWorker`; foi ali que entrou.
12. **`dbo.Evidencia`** existe (migration 025): o 032 entrou sem adaptação.
13. **Status `Incompleto` dos runs** não tinha migration na spec: criei a 033
    (CHECK de `RunCheckagem`, `RunArquivos` e `VarreduraEtapa`).
14. **Flags fora da lista do config:** a política de veredito (C) e a gravação de
    achado (D) não são módulos da lista; ganharam as flags `Veredito` e `Achados`.
15. **`Random.Shared`:** a única ocorrência era o jitter do retry
    (`FalhaTransiente`), não o fluxo de teste. Agora aceita `SeedRun` e, sem
    semente, usa `RandomNumberGenerator` (mesmo ruído uniforme). É a única
    mudança fora de flag, sem efeito de comportamento.

## Checklist do autor (itens de A–E)
- `grep -rn "Random.Shared\|new Random()"`: em `src/` não acha nada (o `SeedRun`
  usa `new Random(aSeed)`). Acha só `tests/.../AnaliseCodigoTests.cs:150`, que é
  dado de teste da regra SAST que detecta `new Random()` e precisa ficar.
- Nenhum módulo emite achado sem Prova, Controle e Baseline: **não**. A regra
  existe e vale com `Achados`, mas os módulos ainda não produzem as evidências (D.3).
- Confianca preenchida em 100% dos achados: **sim**. A coluna é `NOT NULL` com
  default, e com `Veredito` todo `AchadoEtapa` recebe confiança antes do veredito.
- Veredito ignora Suspeita (para reprovar): **sim**, com `Veredito`.
- Orçamento estourado nunca resulta em Aprovado: **sim**, em Arquivos e Checagem.
- Flags Fidelidade desligam módulo sem erro: **sim**. Desligadas, o código roda
  pelo caminho antigo (testes antigos verdes e testes que comparam com e sem flag).
- RELATORIO.md atualizado: este texto.

## Pendente (A–E)
- Eixo (B) e orçamento/semente (E) em Validacao, SqliLab, DAST e Carga: as
  colunas `Eixo` existem (030) e as flags estão no config, mas nenhum código
  desses módulos foi alterado.
- `ConfirmadorAchado` ainda não é chamado por nenhum módulo para reexecutar a prova.
- D.3: controles negativos por módulo (IDOR, SQLi, Header, Arquivos, mass assignment).
- Testes contra banco real das migrations 029–033: o projeto não tem banco de
  teste; os scripts são idempotentes e foram escritos sobre o esquema das
  migrations anteriores, mas não foram executados num SQL Server nesta sessão.

## Auditoria das migrations 029–033 num banco descartável (21/12/2026)
LocalDB não está instalado nesta máquina (não há `sqllocaldb`). Em vez de
instalar, usei um banco descartável **`RAD_RadTestSecurity_CI`** na instância
local `.\SQLTESTE2022`. O banco real (`RAD_RadTestSecurity`) não foi tocado: o
`database/executar-todas.ps1 -Banco <nome>` copia os scripts para uma pasta
temporária trocando o nome do banco. Os dois scripts novos aceitam `-Servidor`
e `-Banco` (o padrão é o LocalDB `(localdb)\RadTestCI`) e geram `tabelas.txt`
e `colunas.txt` numa pasta temporária, fora do repositório.

- `database/executar-todas.ps1`: roda da 001 até a última (ou até `-Ate N`) e para no primeiro erro.
- `database/auditar-migrations.ps1`: confere as tabelas `dbo.X` e as colunas `COL_LENGTH` das migrations 020–039.

**Primeira execução** (base migrada só até a 027):
```
TABELA INEXISTENTE: SeqCodigoAlvo em 023_indices_performance.sql
TABELA INEXISTENTE: RunBaseline em 029_baseline_resposta.sql
COLUNA INEXISTENTE: ResultadoControle.Eixo em 030_eixos.sql
COLUNA INEXISTENTE: ResultadoControle.NaoAplicavelMotivo em 030_eixos.sql
COLUNA INEXISTENTE: ResultadoValidacao.Eixo em 030_eixos.sql
COLUNA INEXISTENTE: ResultadoSqliLab.Eixo em 030_eixos.sql
COLUNA INEXISTENTE: AchadoArquivo.Eixo em 030_eixos.sql
COLUNA INEXISTENTE: AlertaDast.Eixo em 030_eixos.sql
COLUNA INEXISTENTE: Achado.Situacao em 031_confianca.sql
COLUNA INEXISTENTE: Evidencia.Papel em 032_papel_evidencia.sql
```
Leitura: nenhuma referência quebrada. Toda linha de 029–032 é a tabela ou a
coluna que a própria migration cria. `CheckagemResultado` e `Situacao` (em
resultado de controle) não aparecem porque as migrations já usavam os nomes
reais (`ResultadoControle`, `Status`). `SeqCodigoAlvo` é falso positivo: a 023
cria uma SEQUENCE, e a auditoria só olhava `sys.tables`; passou a olhar
`sys.objects` dos tipos U e SO.

**Execução final** (base nova, 001→033 do zero): saída vazia.

**Reparos:** nenhuma migration nova precisou de conserto. As 029–033 rodaram
duas vezes seguidas sem erro (idempotentes). Achado no caminho, **pré-existente**:
a `003_seed_playbooks.sql` não é idempotente (na segunda execução viola
`UQ` de `dbo.Conector`), embora o README diga que todas são.

**CHECKs antes** (não existe `dbo.Run`; os runs são uma tabela por módulo):
```
Achado            CK_Achado_Confianca      Heuristico | Provavel | Confirmado
ResultadoControle CK_RC_Status             Pulado | Aviso | Falhou | Passou          (NVARCHAR(8))
RunArquivos       CK_RunArquivos_Status    Cancelado | Erro | Concluido | Rodando | Aguardando
RunCheckagem      CK_RunCheck_Status       Cancelado | Erro | Concluido | Rodando | Aguardando
RunVarredura      CK_RunVarredura_Status   Cancelado | Erro | Concluido | Rodando | Aguardando
VarreduraEtapa    CK_VarreduraEtapa_Status Cancelado | Pulada | Erro | Concluido | Rodando | Pendente
```
**CHECKs depois:** `CK_Achado_Confianca` + `Suspeita`; `CK_RC_Status` +
`NaoAplicavel`, `Incompleto` (coluna alargada para NVARCHAR(16));
`CK_RunArquivos_Status`, `CK_RunCheck_Status` e `CK_VarreduraEtapa_Status` +
`Incompleto`. Cada CHECK é derrubado pelo nome e recriado com todos os valores
atuais mais os novos. `IX_Achado_Confirmado` foi criado.
- Confianca: os valores não foram padronizados. `Provavel` continua valendo,
  além de Heuristico, Suspeita e Confirmado, porque o `AchadoClassificador` grava
  `Provavel` para DAST e Fuzzing e há linhas com esse valor. O veredito tem um
  gatilho só: `Confianca = 'Confirmado'`.
- `FalhaTransiente`: compila sem injetar nada (o `SeedRun` é parâmetro opcional).

**Build e testes no lugar** (API local parada a pedido do usuário):
`dotnet build` com 0 avisos e 0 erros; `dotnet test` com 581/581.
**API contra o banco CI** (variável de ambiente `ConnectionStrings__DefaultConnection`,
porta 5199, sem mexer no `appsettings.Database.json`): login do admin seed OK,
`GET /api/dashboard` 200, `/health/ready` Healthy. A UI não foi aberta. A API
de teste foi parada depois, e a API local do usuário **não** foi religada.

## Ordem de ligar as flags
1. **Agora:** `Achados` off, `Veredito` off.
2. **Depois do D.3 em todos os módulos:** `Achados` on, `Veredito` off.
3. **Por último:** `Achados` on e `Veredito` on.

Critério para ligar `Achados`: `grep -rn 'Papel = "Controle"' src/` precisa
aparecer em todos os módulos que emitem achado. Hoje não aparece em nenhum.

## D.3 — Arquivos com três evidências (21/12/2026)
**Feito, atrás de `Fidelidade:Arquivos`** (desligado por padrão). Com a flag ligada, cada sonda
do site passa pelas regras, nesta ordem (`DecisaoArquivos`, em `Services/ArquivosService.cs`):
1. `Classificacao == Soft404` → sem achado; só uma linha `SITE-NAOAPLICAVEL` (Info) no resultado do módulo, com os caminhos.
2. `AssinaturaConteudo.Confere(...) == false` → `Suspeita`, motivo "assinatura de conteúdo não confere".
3. Content-Type da prova igual ao do fallback → `Suspeita`, motivo "mesmo content-type do fallback".
4. O resto (Real e com assinatura) vai ao `ConfirmadorAchado`: reproduziu duas vezes → `Confirmado`; não reproduziu → `Suspeita` ("não reproduziu").

Toda linha que vira achado leva as três evidências, já mascaradas: **Baseline** (o caminho
aleatório `rts-<marca>` do run, com status, hash normalizado e Content-Type), **Controle**
(`ControleNegativoArquivos.Montar` com o caminho inexistente `radtest-nao-existe-<seed>`) e
**Prova** (URL, cabeçalhos da requisição e os 64 primeiros bytes do corpo). O teto de bytes das
sondas sobe para 4 MB, e a assinatura de zip lê só os 4 primeiros bytes.
`AchadoService.RegistrarComEvidenciasAsync` mascara as três evidências e grava achado, Baseline,
Controle, Prova e a marca SemControle (quando Suspeita) num `TransactionScope` só. Se qualquer
INSERT falha, nada fica gravado.

**Testes** (`BlocoD3ArquivosTests`, 15):
- SPA com index para tudo: zero achados e a linha NaoAplicavel.
- SPA com .env real: Confirmado, três evidências, Baseline ≠ Controle.
- .env HTML com A=B: Suspeita por assinatura.
- .zip respondendo HTML: Suspeita, `EhZip` falso.
- Mesmo content-type do fallback: Suspeita.
- Não reproduziu: Suspeita.
- Lab com .env, .git/HEAD, backup.zip e dump.sql plantados: os quatro Confirmado.
- Mesmo achado duas vezes: uma linha, Ocorrencias=2.
- Falha forçada na 3ª evidência: nada gravado.
- Flag desligada: caminho antigo.
- O veredito respeita a Suspeita do módulo.

`BlocoD3ArquivosSqlTests` repete Ocorrencias=2, papéis, SemControle e rollback contra SQL Server de verdade. Só roda com `RADTEST_SQL_INTEGRACAO`; rodado no banco CI, passou. Também passou a prova inversa: com um banco inexistente, falha.

**Aceite:**
- `grep -c "PapelEvidencia" src/RadTestSecurity.Api/Services/ArquivosService.cs` → **4**.
- SPA: sem .env/.git/backup.
- Lab: arquivos plantados reportados como Confirmado.

### Divergências do D.3
1. **Onde mora a lógica.** O módulo Arquivos roda em `Workers/ArquivosWorker.cs`; `ArquivosService.cs` só inicia e lista runs. A decisão e a montagem das evidências (`DecisaoArquivos`) ficaram em `ArquivosService.cs`, por isso o grep do aceite bate ali; o worker só chama.
2. **Gravação pelo VarreduraWorker, não pelo worker do módulo.**
   - `Achado.PrimeiroRunId` e `Achado.UltimoRunId` são FK de `RunVarredura`. O worker de Arquivos só conhece o Id do `RunArquivos`.
   - Gravar dali quebraria a FK e o `MarcarAusentesComoCorrigidos`, que compara run ids, e contaria Ocorrencias duas vezes por varredura.
   - Por isso o módulo guarda confiança, motivo e as três evidências (mascaradas) no `AchadoArquivo` (migration **035**, colunas novas, INSERT novo só quando há evidência).
   - Depois, `Normalizador.DeArquivos` as leva ao `AchadoEtapa`, e o `AchadoService.RegistrarAsync` encaminha ao `RegistrarComEvidenciasAsync` quando a flag está ligada e as três existem. Esse é o "a assinatura antiga delega para ele".
   - Run avulso de Arquivos (fora de varredura) continua sem gravar em `Achado`, como antes.
3. **Nomes que não existem no código:**
   - `AchadoNovo` foi criado (record).
   - `InserirAsync` virou o `UpsertAsync` existente (MERGE, `Ocorrencias + 1`).
   - `MarcarSemControleAsync` virou `AtualizarSituacaoAsync(id, "SemControle")`; com Confirmado, ele limpa uma marca antiga.
   - `Confianca.Suspeita` virou `RegraEvidencia.Suspeita`.
4. **Transação:** `TransactionScope` (async flow, ReadCommitted) em volta das chamadas do repositório. As conexões abrem uma depois da outra, sem promover a transação distribuída; isso foi conferido no banco.
5. **Regra 3 só com fallback 2xx.** Se o caminho inexistente responde 404, não há "fallback", e o Content-Type igual (ex.: o 404 em text/html e o elmah em text/html) não rebaixa. Sem isso, o lab perderia achados legítimos.
6. **Sondas sem assinatura conhecida** (appsettings, web.config, elmah, listagem...): a validação de conteúdo da própria sonda (`EstaExposto`) continua sendo a porta, antes das regras 3 e 4. Com assinatura (env, githead, zip, sql), as regras 1 a 4 decidem sozinhas, sem o filtro antigo de HTML.
7. **Classificação `SemBaseline`** (a sonda do caminho inexistente falhou) → `Suspeita`, motivo "sem baseline do run".
8. **Suspeita no título:** o título do achado ganha "(suspeita: <motivo>)", e o veredito (com `Veredito` ligado) trata como ressalva. Com `Achados` ligado, o `ComConfianca` não promove a Confirmado o que o módulo decidiu como Suspeita.
9. **Critério de ligar `Achados`:** o código usa a constante `PapelEvidencia.Controle`, não o literal. Use `grep -rn "PapelEvidencia.Controle" src/`; hoje cobre o módulo Arquivos.
10. Os contadores do `RunArquivos` (críticos, altos...) e a narrativa do módulo contam a severidade, inclusive de Suspeita. O veredito da varredura é o que separa por confiança.

## Rodada 3 — seeds, Provavel, UI (21/12/2026)
- **Seeds da 003 idempotentes** (`8293b3b`):
  - Conectores entram por Codigo/Nome, o admin por Email, cada playbook com seus controles por Nome, e as configurações por Chave.
  - Migration **034** cria `UX_Conector_Nome`; é idempotente e para com erro se houver nome repetido.
  - Antes, nenhuma das bases (CI e a do usuário) tinha Nome repetido.
  - `executar-todas.ps1` rodou duas vezes seguidas no banco CI com exit 0. Contagens iguais depois da 2ª: 2 conectores, 1 usuário, 3 playbooks, 43 controles, 8 configurações.
  - Divergência: a chave única que estourava era `Conector.Codigo` (UQ da 002), não Nome. A guarda confere os dois.
- **Provavel** (`470cb9d`): fica Provavel e entra como ressalva, nunca reprovação. Detalhe no bloco C.
- **D.3 Arquivos** (`af4d79c`): seção acima.
- **UI:**
  - `rodar-tudo.bat` subiu a API em :5189 (`/health/ready` Healthy) e a UI em :5173, contra o banco do próprio usuário (`appsettings.Database.json` intocado). O bat também abre o navegador padrão.
  - Conferência única no navegador: a tela de login abriu, o login com o admin seed (senha local) funcionou, e a Visão Geral carregou com as últimas execuções do usuário.
  - API e UI ficaram no ar.
  - As migrations 034 e 035 **não** foram aplicadas no banco do usuário: com as flags desligadas, o código não usa as colunas novas.
