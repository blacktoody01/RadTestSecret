-- ============================================================
-- RAD RadTestSecurity — Seed: Playbooks + Controles + Admin
-- Execute APÓS 002_create_tables.sql
-- sqlcmd: use -f 65001 (UTF-8) para não corromper acentos
-- Ex.: sqlcmd -S localhost\SQLTESTE2022 -E -f 65001 -i 003_seed_playbooks.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

-- ============================================================
-- CONECTORES
-- ============================================================
-- Idempotente: a chave única real é Codigo (UQ da 002); Nome também é conferido (índice único na 034).
IF NOT EXISTS (SELECT 1 FROM dbo.Conector WHERE Codigo = N'GestaoDesconto' OR Nome = N'RAD Gestão de Descontos')
    INSERT INTO dbo.Conector (Codigo, Nome, Descricao) VALUES
    (N'GestaoDesconto', N'RAD Gestão de Descontos',
     N'Conector para a aplicação RAD Gestão de Descontos: Next.js estático + ASP.NET Core 8 API no IIS');
IF NOT EXISTS (SELECT 1 FROM dbo.Conector WHERE Codigo = N'Generico' OR Nome = N'Conector Genérico')
    INSERT INTO dbo.Conector (Codigo, Nome, Descricao) VALUES
    (N'Generico', N'Conector Genérico',
     N'Conector genérico para qualquer aplicação web: health + URLs informadas pelo time');
GO

-- ============================================================
-- USUÁRIO ADMIN INICIAL
-- Senha inicial: definida localmente (nao versionada). Trocar no primeiro login.
-- Hash BCrypt gerado offline
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM dbo.Usuario WHERE Email = N'admin@radinfo.com.br')
INSERT INTO Usuario (Nome, Email, SenhaHash, Papel) VALUES
('Administrador RAD', 'admin@radinfo.com.br',
 '$2a$11$u7gpwru1KUKiShZWoFfRL.d9K.fXOz3qxGU3LfwnrOB9TkBuTojZK', 'Admin');
GO

-- ============================================================
-- PLAYBOOK: API ASP.NET Core (padrão RAD)
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM dbo.Playbook WHERE Nome = N'API ASP.NET Core (RAD Padrão)')
BEGIN
DECLARE @PbApiId INT;
INSERT INTO Playbook (Nome, Descricao, TipoApp) VALUES
('API ASP.NET Core (RAD Padrão)',
 'Playbook completo para APIs ASP.NET Core 8 com JWT, health em /health, deploy no IIS.',
 'ApiAspNet');
SET @PbApiId = SCOPE_IDENTITY();

INSERT INTO PlaybookControle (PlaybookId, ControleCodigo, Nome, Categoria, Descricao, Severidade, Ordem) VALUES
(@PbApiId, 'HTTP-01', 'HTTPS obrigatório',        'Http', 'URL com https:// responde 200. Certificado válido.',          'High',     1),
(@PbApiId, 'HTTP-02', 'Certificado TLS válido',   'Http', 'Cert não expirado, emitido por CA reconhecida.',             'Critical', 2),
(@PbApiId, 'HTTP-03', 'Redirect HTTP→HTTPS',      'Http', 'http:// redireciona 301/302 para https://.',                 'High',     3),
(@PbApiId, 'HTTP-04', 'X-Content-Type-Options',   'Http', 'Header presente com valor nosniff.',                        'Medium',   4),
(@PbApiId, 'HTTP-05', 'X-Frame-Options',          'Http', 'Presente ou CSP com frame-ancestors configurado.',          'Medium',   5),
(@PbApiId, 'HTTP-06', 'Referrer-Policy',          'Http', 'Header presente com política defensiva.',                   'Low',      6),
(@PbApiId, 'HTTP-07', 'Content-Security-Policy',  'Http', 'CSP presente; aviso se unsafe-inline irrestrito.',          'Medium',   7),
(@PbApiId, 'HTTP-08', 'HSTS',                     'Http', 'Strict-Transport-Security em ambientes Homolog/Cliente.',   'High',     8),
(@PbApiId, 'HTTP-09', 'Stack oculto',             'Http', 'X-Powered-By ausente ou genérico em produção.',            'Low',      9),
(@PbApiId, 'HTTP-10', 'CORS seguro',              'Http', 'Allow-Origin * = aviso; * + credentials = falha.',         'High',     10),
(@PbApiId, 'API-01',  'Health anônimo',           'Api',  'GET /health → 200 sem token (padrão RAD obrigatório).',     'Critical', 11),
(@PbApiId, 'API-02',  'Rotas exigem JWT',         'Api',  'GET /api/recurso sem token → 401.',                         'Critical', 12),
(@PbApiId, 'API-03',  'Token inválido → 401',     'Api',  'Token malformado → 401, não 500.',                          'High',     13),
(@PbApiId, 'API-04',  'Método não permitido',     'Api',  'DELETE /health → 405 ou 404, não 500.',                    'Medium',   14),
(@PbApiId, 'API-05',  'Body inválido → 400',      'Api',  'JSON quebrado → 400, sem stack trace no body.',             'High',     15),
(@PbApiId, 'API-06',  'Rate limit documentado',   'Api',  'Se declarado, verifica resposta 429 controlada.',           'Medium',   16),
(@PbApiId, 'API-07',  'Path traversal rejeitado', 'Api',  '../ em path → 400/404, não 200 ou 500.',                   'High',     17),
(@PbApiId, 'FRT-01',  'Redirect para login',      'Front','Rota autenticada sem cookie → redirect para /login.',       'High',     18),
(@PbApiId, 'FRT-02',  'Storage de token',         'Front','Aviso se localStorage (padrão RAD = sessionStorage).',     'Medium',   19),
(@PbApiId, 'FRT-03',  'Cache assets estáticos',   'Front','_next/static com Cache-Control: public, max-age adequado.','Low',      20),
(@PbApiId, 'FRT-04',  'Login sem enumeração',     'Front','401 genérico — não vaza "usuário não existe".',             'High',     21),
(@PbApiId, 'FRT-05',  'Front retorna HTML',       'Front','GET / → 200 HTML, não JSON da API.',                        'Medium',   22),
(@PbApiId, 'CFG-01',  'Pool IIS isolado',         'Config','Pool dedicado, 32-bit off, identity correta.',             'Medium',   23),
(@PbApiId, 'CFG-02',  'appsettings não expostos', 'Config','GET /appsettings.json → 404.',                             'High',     24),
(@PbApiId, 'CFG-03',  'Swagger não em produção',  'Config','GET /swagger em Cliente → 404 (aviso se 200).',           'Medium',   25);
END
GO

-- ============================================================
-- PLAYBOOK: Front Estático IIS
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM dbo.Playbook WHERE Nome = N'Front Estático IIS (Next.js export)')
BEGIN
DECLARE @PbFrontId INT;
INSERT INTO Playbook (Nome, Descricao, TipoApp) VALUES
('Front Estático IIS (Next.js export)',
 'Playbook para aplicações front-end exportadas estaticamente no IIS (sem SSR).',
 'FrontEstatico');
SET @PbFrontId = SCOPE_IDENTITY();

INSERT INTO PlaybookControle (PlaybookId, ControleCodigo, Nome, Categoria, Descricao, Severidade, Ordem) VALUES
(@PbFrontId, 'HTTP-04', 'X-Content-Type-Options',  'Http',  'Header nosniff presente.',                     'Medium',   1),
(@PbFrontId, 'HTTP-05', 'X-Frame-Options',         'Http',  'Clickjacking protection.',                     'Medium',   2),
(@PbFrontId, 'HTTP-07', 'Content-Security-Policy', 'Http',  'CSP presente.',                                'Medium',   3),
(@PbFrontId, 'HTTP-09', 'Stack oculto',            'Http',  'X-Powered-By ausente.',                        'Low',      4),
(@PbFrontId, 'FRT-01',  'Redirect para login',     'Front', 'Rota privada redireciona sem token.',          'High',     5),
(@PbFrontId, 'FRT-03',  'Cache assets estáticos',  'Front', 'Assets _next com cache adequado.',             'Low',      6),
(@PbFrontId, 'FRT-05',  'Front retorna HTML',      'Front', 'GET / → 200 HTML.',                            'Medium',   7),
(@PbFrontId, 'CFG-02',  'appsettings não expostos','Config','appsettings.json não acessível via web.',       'High',     8),
(@PbFrontId, 'CFG-03',  'Swagger não em produção', 'Config','Swagger ausente no ambiente Cliente.',         'Medium',   9);
END
GO

-- ============================================================
-- PLAYBOOK: App Genérica
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM dbo.Playbook WHERE Nome = N'Aplicação Genérica')
BEGIN
DECLARE @PbGenId INT;
INSERT INTO Playbook (Nome, Descricao, TipoApp) VALUES
('Aplicação Genérica',
 'Playbook básico para qualquer aplicação web: transport, auth, health.',
 'Generico');
SET @PbGenId = SCOPE_IDENTITY();

INSERT INTO PlaybookControle (PlaybookId, ControleCodigo, Nome, Categoria, Descricao, Severidade, Ordem) VALUES
(@PbGenId, 'HTTP-01', 'HTTPS obrigatório',       'Http', 'HTTPS configurado.',          'High',     1),
(@PbGenId, 'HTTP-02', 'Certificado TLS válido',  'Http', 'Cert válido e não expirado.', 'Critical', 2),
(@PbGenId, 'HTTP-04', 'X-Content-Type-Options',  'Http', 'nosniff presente.',           'Medium',   3),
(@PbGenId, 'HTTP-10', 'CORS seguro',             'Http', 'Origem não irrestrita.',      'High',     4),
(@PbGenId, 'API-01',  'Health anônimo',          'Api',  'Health endpoint acessível.',  'High',     5),
(@PbGenId, 'API-02',  'Rotas exigem auth',       'Api',  'Endpoint protegido → 401.',   'Critical', 6);
END
GO

-- ============================================================
-- CONFIGURAÇÕES PADRÃO DO SISTEMA
-- ============================================================
INSERT INTO Configuracao (Chave, Valor, Descricao)
SELECT v.Chave, v.Valor, v.Descricao FROM (VALUES
('Carga.VusMaximoGlobal',     '100',  'Número máximo de VUs em qualquer run de carga'),
('Carga.RpsMaximoGlobal',     '500',  'RPS máximo global (teto de segurança)'),
('Carga.LimiarAbortErroPerc', '15',   'Taxa de erro % para abortar run automaticamente'),
('Dast.ZapPorta',             '8090', 'Porta do daemon OWASP ZAP'),
('Dast.ZapHost',              'localhost', 'Host do daemon OWASP ZAP'),
('Dast.TimeoutSegundos',      '600',  'Timeout máximo de um scan DAST'),
('Auth.JwtExpMinutos',        '480',  'Expiração do JWT em minutos (8h)'),
('Sistema.Versao',            '1.0.0','Versão atual do RadTestSecurity')
) AS v (Chave, Valor, Descricao)
WHERE NOT EXISTS (SELECT 1 FROM dbo.Configuracao c WHERE c.Chave = v.Chave);
GO

PRINT 'Seed concluído com sucesso.';
GO
