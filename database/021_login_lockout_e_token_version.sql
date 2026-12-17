-- ============================================================
-- RAD RadTestSecurity — Lockout progressivo de login e revogação de JWT (fase 4)
-- ============================================================

IF COL_LENGTH('dbo.Usuario', 'TentativasFalhas') IS NULL
    ALTER TABLE dbo.Usuario ADD TentativasFalhas INT NOT NULL CONSTRAINT DF_Usuario_TentativasFalhas DEFAULT (0);
GO
IF COL_LENGTH('dbo.Usuario', 'BloqueadoAte') IS NULL
    ALTER TABLE dbo.Usuario ADD BloqueadoAte DATETIME2(3) NULL;
GO
IF COL_LENGTH('dbo.Usuario', 'TokenVersion') IS NULL
    ALTER TABLE dbo.Usuario ADD TokenVersion INT NOT NULL CONSTRAINT DF_Usuario_TokenVersion DEFAULT (0);
GO
