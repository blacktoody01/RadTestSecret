# RAD RadTestSecurity — Task List

## Fase 1 — Fundação

### Estrutura do Projeto
- [x] Criar task.md
- [x] Scaffolding .sln + RadTestSecurity.Api (dotnet new)
- [x] Scaffolding rad-test-security-ui (Vite React TS)
- [x] Instalar dependências NuGet (Dapper, BCrypt, JWT, NBomber, Swashbuckle)
- [x] Instalar dependências NPM (MUI, React Query, Axios, AG Grid, Recharts)

### Banco de Dados
- [x] 001_create_database.sql
- [x] 002_create_tables.sql (todas as tabelas)
- [x] 003_seed_playbooks.sql (25 controles + playbooks)
- [x] Executar scripts no SQL Server (localhost\SQLTESTE2022)
- [x] 004_fix_admin_password.sql (hash BCrypt válido)
- [x] 005_seed_alvo_lab.sql (alvo local da própria API)

### Backend — Fundação
- [x] Program.cs (DI, JWT, CORS, Swagger)
- [x] appsettings.json + appsettings.Database.json
- [x] Models (Alvo, AlvoRota, Usuario, RunCheckagem, RunDast, RunCarga, etc.)
- [x] DTOs
- [x] AuditMiddleware.cs
- [x] AuthController + AuthService + UsuarioRepository (JWT login)
- [x] AlvoController + AlvoService + AlvoRepository

### Backend — Conectores
- [x] IConector.cs (interface)
- [x] GestaoDescontoConector.cs
- [x] GenericoConector.cs

### Backend — 25 Controles Defensivos
- [x] ICheckRule.cs (interface base)
- [x] HTTP-01 a HTTP-10
- [x] API-01 a API-07
- [x] FRT-01 a FRT-05
- [x] CFG-01 a CFG-03
- [x] CheckagemController + CheckService + RunRepository

### Frontend — Fundação
- [x] radTheme.ts
- [x] App.tsx (Router + ThemeProvider)
- [x] apiClient.ts
- [x] Sidebar.tsx / TopBar
- [x] StatusBubble.tsx, ScoreGauge.tsx, ConfirmacaoDialog.tsx
- [x] DashboardPage.tsx
- [x] AlvosPage.tsx
- [x] CheckagemPage.tsx
- [x] LoginPage.tsx

## Fase 2 — DAST (Ataque Simulado)

- [x] ZapOrchestratorService + DastJobWorker
- [x] Vetores via ZAP (SQLi, XSS, CSRF, JWT, IDOR, BizLogic, PathTraversal, Misconfig)
- [x] DastController + DastService
- [x] DastPage.tsx
- [x] tools/zap/README-zap-install.md

## Fase 3 — Carga e Performance

- [x] NBomber (CargaJobWorker)
- [x] CargaController + CargaService
- [x] CargaPage.tsx
- [x] Perfis Fumaça / Homolog / Pico / Custom

## Fase 4 — Polimento

- [x] HistoricoPage.tsx (AG Grid + comparar 2 runs)
- [x] PlaybooksPage.tsx
- [x] ConfigPage.tsx
- [x] Export CSV
- [x] README.md
- [x] AuditMiddleware registrado no pipeline
