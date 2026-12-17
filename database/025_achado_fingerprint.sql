-- ============================================================
-- RAD RadTestSecurity — Evidência com cadeia de hash (fase 7)
-- A tabela Achado já dedupa por (AlvoId, Etapa, Chave), já tem Ocorrencias,
-- PrimeiraVez/UltimaVez e vira Reincidente ao reaparecer (ver AchadoRepository.UpsertAsync).
-- O que falta é histórico de evidência à prova de adulteração: cada versão nova
-- amarrada por hash na anterior, não só a última sobrescrevendo a coluna Evidencia.
-- ============================================================

IF OBJECT_ID('dbo.Evidencia', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Evidencia
    (
        Id                 BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Evidencia PRIMARY KEY,
        AchadoId           INT NOT NULL CONSTRAINT FK_Evidencia_Achado REFERENCES dbo.Achado(Id),
        ConteudoMascarado  NVARCHAR(MAX) NOT NULL,
        HashAnterior       CHAR(64) NULL,
        Hash               CHAR(64) NOT NULL,
        RunId              INT NULL,
        CriadoEm           DATETIME2(3) NOT NULL CONSTRAINT DF_Evidencia_CriadoEm DEFAULT (SYSUTCDATETIME())
    );
    CREATE INDEX IX_Evidencia_AchadoId ON dbo.Evidencia (AchadoId, Id);
    PRINT 'Tabela dbo.Evidencia (cadeia de hash) criada.';
END
GO
