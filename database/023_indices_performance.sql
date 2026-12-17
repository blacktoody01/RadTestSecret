-- ============================================================
-- RAD RadTestSecurity — Performance (fase 6)
-- Sequence pro código interno do Alvo (substitui MAX(CAST(...)) + scan da tabela
-- inteira a cada cadastro) e índices nos FKs mais consultados.
-- ============================================================

IF OBJECT_ID('dbo.SeqCodigoAlvo', 'SO') IS NULL
BEGIN
    DECLARE @proximo BIGINT = (
        SELECT ISNULL(MAX(CAST(CodigoInterno AS BIGINT)), 0) + 1
        FROM dbo.Alvo
        WHERE LEN(CodigoInterno) BETWEEN 1 AND 18 AND CodigoInterno NOT LIKE '%[^0-9]%'
    );
    DECLARE @sql NVARCHAR(400) = N'CREATE SEQUENCE dbo.SeqCodigoAlvo AS BIGINT START WITH '
        + CAST(@proximo AS NVARCHAR(20)) + N' INCREMENT BY 1;';
    EXEC sp_executesql @sql;
    PRINT 'Sequence dbo.SeqCodigoAlvo criada, começando em ' + CAST(@proximo AS NVARCHAR(20)) + '.';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AlvoRota_AlvoId' AND object_id = OBJECT_ID('dbo.AlvoRota'))
    CREATE INDEX IX_AlvoRota_AlvoId ON dbo.AlvoRota (AlvoId);
GO

IF OBJECT_ID('dbo.Achado', 'U') IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Achado_AlvoId_Status' AND object_id = OBJECT_ID('dbo.Achado'))
    CREATE INDEX IX_Achado_AlvoId_Status ON dbo.Achado (AlvoId, Status);
GO

IF OBJECT_ID('dbo.AchadoArquivo', 'U') IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AchadoArquivo_RunArquivosId' AND object_id = OBJECT_ID('dbo.AchadoArquivo'))
    CREATE INDEX IX_AchadoArquivo_RunArquivosId ON dbo.AchadoArquivo (RunArquivosId);
GO
