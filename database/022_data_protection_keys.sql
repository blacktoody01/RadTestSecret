-- ============================================================
-- RAD RadTestSecurity — Chaves do Data Protection persistidas no banco (fase 5)
-- Hoje ficam em %LOCALAPPDATA% (DPAPI, por máquina); isso quebra em múltiplas
-- instâncias/containers, porque cada uma geraria sua própria chave e nenhuma
-- conseguiria ler a credencial de laboratório cifrada por outra.
-- ============================================================

IF OBJECT_ID('dbo.ChaveProtecaoDados', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ChaveProtecaoDados
    (
        Id       UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_ChaveProtecaoDados PRIMARY KEY,
        Xml      NVARCHAR(MAX) NOT NULL,
        CriadoEm DATETIME2(3) NOT NULL CONSTRAINT DF_ChaveProtecaoDados_CriadoEm DEFAULT (SYSUTCDATETIME())
    );
    PRINT 'Tabela dbo.ChaveProtecaoDados criada.';
END
GO
