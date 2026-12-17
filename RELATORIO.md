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
