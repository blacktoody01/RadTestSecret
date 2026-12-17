-- ============================================================
-- 014 — Distribuição de status HTTP na etapa de Carga
-- Hoje a Carga só grava a taxa de erro agregada (% de respostas não-2xx), sem dizer
-- se o "erro" foi 429 (rate limit — rejeição controlada e esperada), 5xx (bug real do
-- servidor sob carga) ou 0 = sem resposta (timeout/conexão recusada — pode ser ruído
-- do próprio gerador de carga, não do alvo). Sem isso, qualquer API com rate limit ou
-- gate de autenticação reprova o veredito por "taxa de erro alta" mesmo estando saudável.
--
-- StatusCodesJson: dicionário {"codigo": contagem} serializado (ex.: {"200":712,"429":280,"0":8}).
-- "0" é o código-sentinela para exceção/timeout/conexão recusada (nenhuma resposta HTTP chegou).
--
-- Idempotente: pode rodar mais de uma vez.
-- ============================================================
USE RAD_RadTestSecurity;
GO

IF COL_LENGTH('RunCarga', 'StatusCodesJson') IS NULL
    ALTER TABLE RunCarga ADD StatusCodesJson NVARCHAR(500) NULL;
GO

PRINT 'RunCarga: coluna StatusCodesJson pronta.';
GO
