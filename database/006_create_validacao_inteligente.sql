-- ============================================================
-- RAD RadTestSecurity — Validação Inteligente (provas controladas)
-- Execute no SQL Server (Windows auth): localhost\SQLTESTE2022
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF OBJECT_ID('ResultadoValidacao', 'U') IS NULL
AND OBJECT_ID('RunValidacao', 'U') IS NULL
BEGIN
    CREATE TABLE RunValidacao (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId              INT            NOT NULL REFERENCES Alvo(Id),
        Status              NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunValidacao_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso           INT            NOT NULL DEFAULT 0,
        TotalProvas         INT            NULL,
        ConseguiuLer        INT            NOT NULL DEFAULT 0,
        ConseguiuGravar     INT            NOT NULL DEFAULT 0,
        Exposicoes          INT            NOT NULL DEFAULT 0,
        IndicadoresInjecao  INT            NOT NULL DEFAULT 0,
        ResumoNarrativa     NVARCHAR(MAX)  NULL,
        IniciadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm         DATETIME2      NULL,
        IniciadoPorId       INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE ResultadoValidacao (
        Id                  BIGINT IDENTITY(1,1) PRIMARY KEY,
        RunValidacaoId      INT            NOT NULL REFERENCES RunValidacao(Id) ON DELETE CASCADE,
        TipoProva           NVARCHAR(32)   NOT NULL,
        Metodo              NVARCHAR(10)   NOT NULL,
        Rota                NVARCHAR(512)  NOT NULL,
        Conseguiu           BIT            NOT NULL DEFAULT 0,
        StatusHttp          INT            NULL,
        Detalhe             NVARCHAR(MAX)  NULL,
        Evidencia           NVARCHAR(MAX)  NULL,
        Recomendacao        NVARCHAR(MAX)  NULL,
        Impacto             NVARCHAR(32)   NOT NULL DEFAULT 'Info',
        ColetadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE()
    );

    CREATE INDEX IX_RunValidacao_AlvoId ON RunValidacao(AlvoId);
    CREATE INDEX IX_ResultadoValidacao_Run ON ResultadoValidacao(RunValidacaoId);
END
GO
