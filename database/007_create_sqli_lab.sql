-- ============================================================
-- RAD RadTestSecurity — SQL Injection Lab (provas controladas)
-- Execute APÓS 006_create_validacao_inteligente.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF OBJECT_ID('ResultadoSqliLab', 'U') IS NULL
AND OBJECT_ID('RunSqliLab', 'U') IS NULL
BEGIN
    CREATE TABLE RunSqliLab (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId              INT            NOT NULL REFERENCES Alvo(Id),
        Modo                NVARCHAR(16)   NOT NULL DEFAULT 'Select'
            CONSTRAINT CK_RunSqliLab_Modo CHECK (Modo IN ('Select','Insert')),
        Status              NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunSqliLab_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso           INT            NOT NULL DEFAULT 0,
        TotalTentativas     INT            NULL,
        Vulneraveis         INT            NOT NULL DEFAULT 0,
        Seguros             INT            NOT NULL DEFAULT 0,
        Erros               INT            NOT NULL DEFAULT 0,
        ResumoNarrativa     NVARCHAR(MAX)  NULL,
        IniciadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm         DATETIME2      NULL,
        IniciadoPorId       INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE ResultadoSqliLab (
        Id                  BIGINT IDENTITY(1,1) PRIMARY KEY,
        RunSqliLabId        INT            NOT NULL REFERENCES RunSqliLab(Id) ON DELETE CASCADE,
        Categoria           NVARCHAR(32)   NOT NULL,    -- UnionBased | BooleanBased | ErrorBased | TimeBased | StackedQuery | CommentInjection
        Metodo              NVARCHAR(10)   NOT NULL,
        Rota                NVARCHAR(512)  NOT NULL,
        Parametro           NVARCHAR(256)  NULL,
        Payload             NVARCHAR(1024) NOT NULL,
        Conseguiu           BIT            NOT NULL DEFAULT 0,
        StatusHttp          INT            NULL,
        TempoRespostaMs     INT            NULL,
        Detalhe             NVARCHAR(MAX)  NULL,
        Evidencia           NVARCHAR(MAX)  NULL,
        Recomendacao        NVARCHAR(MAX)  NULL,
        Impacto             NVARCHAR(32)   NOT NULL DEFAULT 'Info'
            CONSTRAINT CK_ResultSqli_Impacto CHECK (Impacto IN ('Critical','High','Medium','Low','Info')),
        ColetadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE()
    );

    CREATE INDEX IX_RunSqliLab_AlvoId ON RunSqliLab(AlvoId);
    CREATE INDEX IX_ResultadoSqliLab_Run ON ResultadoSqliLab(RunSqliLabId);

    PRINT 'Tabelas SQL Injection Lab criadas com sucesso.';
END
GO
