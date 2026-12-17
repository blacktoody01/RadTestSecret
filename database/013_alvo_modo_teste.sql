-- ============================================================
-- 013 — Modo-teste de homologação no alvo
-- Header secreto que o RadTest envia ao app-alvo (SÓ em homolog) para pular captcha
-- e o portão de versão (HTTP 428), permitindo obter a sessão autenticada no login.
--
-- ModoTesteHeaderNome: nome do header (ex.: X-RadTest-ModoTeste).
-- ModoTesteToken:      o segredo compartilhado com o app-alvo, em TEXTO PURO de propósito
--                      (LoginAlvo é estático e lê direto do Alvo). Segredo SÓ de homologação,
--                      rotacionável, NUNCA reusado em produção. Ver docs/modo-teste-homolog.md.
--
-- Idempotente: pode rodar mais de uma vez.
-- ============================================================
USE RAD_RadTestSecurity;
GO

IF COL_LENGTH('Alvo', 'ModoTesteHeaderNome') IS NULL
    ALTER TABLE Alvo ADD ModoTesteHeaderNome NVARCHAR(100) NULL;   -- só homolog
GO
IF COL_LENGTH('Alvo', 'ModoTesteToken') IS NULL
    ALTER TABLE Alvo ADD ModoTesteToken NVARCHAR(400) NULL;        -- texto puro, segredo rotacionável de homolog
GO

PRINT 'Alvo: colunas ModoTesteHeaderNome/ModoTesteToken prontas.';
GO
