-- ============================================================
-- RAD RadTestSecurity — Arquivos Sensíveis
-- Procura arquivos que não deveriam estar expostos (.env, .git, backups...)
-- no site publicado e no código / pacote de publicação.
-- Execute APÓS 007_create_sqli_lab.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF OBJECT_ID('AchadoArquivo', 'U') IS NULL
AND OBJECT_ID('RunArquivos', 'U') IS NULL
BEGIN
    CREATE TABLE RunArquivos (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId              INT            NOT NULL REFERENCES Alvo(Id),
        VarrerSite          BIT            NOT NULL DEFAULT 1,
        VarrerCodigo        BIT            NOT NULL DEFAULT 0,
        OrigemCodigo        NVARCHAR(16)   NULL
            CONSTRAINT CK_RunArquivos_Origem CHECK (OrigemCodigo IN ('Pasta','Zip')),
        CaminhoCodigo       NVARCHAR(512)  NULL,     -- pasta varrida ou nome do .zip enviado
        Status              NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunArquivos_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso           INT            NOT NULL DEFAULT 0,
        TotalVerificados    INT            NOT NULL DEFAULT 0,
        Criticos            INT            NOT NULL DEFAULT 0,
        Altos               INT            NOT NULL DEFAULT 0,
        Medios              INT            NOT NULL DEFAULT 0,
        Baixos              INT            NOT NULL DEFAULT 0,
        ResumoNarrativa     NVARCHAR(MAX)  NULL,
        IniciadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm         DATETIME2      NULL,
        IniciadoPorId       INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE AchadoArquivo (
        Id                  BIGINT IDENTITY(1,1) PRIMARY KEY,
        RunArquivosId       INT            NOT NULL REFERENCES RunArquivos(Id) ON DELETE CASCADE,
        Frente              NVARCHAR(16)   NOT NULL
            CONSTRAINT CK_AchadoArquivo_Frente CHECK (Frente IN ('Site','Codigo')),
        RegraCodigo         NVARCHAR(32)   NOT NULL,   -- ex.: SITE-ENV, COD-CONNSTR
        Titulo              NVARCHAR(256)  NOT NULL,
        Local               NVARCHAR(1024) NOT NULL,   -- URL ou caminho:linha
        Severidade          NVARCHAR(16)   NOT NULL
            CONSTRAINT CK_AchadoArquivo_Severidade CHECK (Severidade IN ('Critical','High','Medium','Low','Info')),
        Evidencia           NVARCHAR(2048) NULL,       -- SEMPRE mascarada: nunca grava o segredo
        PorQue              NVARCHAR(1024) NULL,       -- explicação para quem está começando
        ComoCorrigir        NVARCHAR(2048) NULL,
        ColetadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE()
    );

    CREATE INDEX IX_RunArquivos_AlvoId ON RunArquivos(AlvoId);
    CREATE INDEX IX_AchadoArquivo_Run ON AchadoArquivo(RunArquivosId);

    PRINT 'Tabelas Arquivos Sensíveis criadas com sucesso.';
END
GO
