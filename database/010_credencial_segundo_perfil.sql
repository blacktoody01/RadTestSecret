-- ============================================================
-- 010 — Segunda credencial de laboratório (Perfil B) para o teste de autorização (IDOR)
-- O teste entra com o Perfil A e o Perfil B e confere se B consegue abrir registros que só A enxerga.
-- Idempotente: pode rodar mais de uma vez.
-- ============================================================
USE RAD_RadTestSecurity;
GO

IF COL_LENGTH('Alvo', 'CredencialLab2Usuario') IS NULL
    ALTER TABLE Alvo ADD CredencialLab2Usuario NVARCHAR(256) NULL;      -- só homolog
GO
IF COL_LENGTH('Alvo', 'CredencialLab2SenhaHash') IS NULL
    ALTER TABLE Alvo ADD CredencialLab2SenhaHash NVARCHAR(512) NULL;    -- criptografada (Data Protection)
GO
-- 1 = os dois perfis são de empresas/clientes diferentes: NÃO deveriam ver os mesmos registros na listagem
IF COL_LENGTH('Alvo', 'CredencialLab2Isolada') IS NULL
    ALTER TABLE Alvo ADD CredencialLab2Isolada BIT NOT NULL CONSTRAINT DF_Alvo_CredencialLab2Isolada DEFAULT 0;
GO
