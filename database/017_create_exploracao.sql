-- ============================================================
-- RAD RadTestSecurity — Exploração controlada (prova de impacto)
-- Cada cadeia parte de um achado já confirmado e prova o estrago,
-- encadeando com o que o recon/arquivos encontraram.
-- Execute APÓS 016_create_recon.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF EXISTS (SELECT 1 FROM sys.check_constraints
           WHERE name = 'CK_VarreduraEtapa_Tipo' AND definition NOT LIKE '%Exploracao%')
BEGIN
    ALTER TABLE VarreduraEtapa DROP CONSTRAINT CK_VarreduraEtapa_Tipo;
    ALTER TABLE VarreduraEtapa ADD CONSTRAINT CK_VarreduraEtapa_Tipo
        CHECK (Tipo IN ('Recon','Arquivos','Checkagem','Validacao','SqliLab','Dast','Exploracao','Carga'));
    PRINT 'Constraint VarreduraEtapa.Tipo agora aceita Exploracao.';
END
GO

IF COL_LENGTH('PoliticaVarredura', 'RodarExploracao') IS NULL
BEGIN
    ALTER TABLE PoliticaVarredura
        ADD RodarExploracao BIT NOT NULL CONSTRAINT DF_PoliticaVarredura_RodarExploracao DEFAULT 1;
    PRINT 'Coluna PoliticaVarredura.RodarExploracao criada.';
END
GO

IF OBJECT_ID('RunExploracao', 'U') IS NULL
BEGIN
    CREATE TABLE RunExploracao (
        Id              INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
        Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunExploracao_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso       INT            NOT NULL DEFAULT 0,
        CadeiasJson     NVARCHAR(MAX)  NULL,
        TotalPassos     INT            NOT NULL DEFAULT 0,
        Sucesso         INT            NOT NULL DEFAULT 0,
        ResumoNarrativa NVARCHAR(MAX)  NULL,
        IniciadoEm      DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm     DATETIME2      NULL,
        IniciadoPorId   INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE ExploracaoPasso (
        Id                INT IDENTITY(1,1) PRIMARY KEY,
        RunExploracaoId   INT            NOT NULL REFERENCES RunExploracao(Id) ON DELETE CASCADE,
        Cadeia            NVARCHAR(32)   NOT NULL
            CONSTRAINT CK_ExploracaoPasso_Cadeia CHECK (Cadeia IN
                ('SegredoExposto','JwtForjado','IdorMassa','PortaBanco','PainelAberto')),
        Ordem             INT            NOT NULL,
        Descricao         NVARCHAR(1024) NOT NULL,
        Sucesso           BIT            NOT NULL DEFAULT 0,
        StatusHttp        INT            NULL,
        Evidencia         NVARCHAR(2048) NULL,
        Impacto           NVARCHAR(16)   NOT NULL DEFAULT 'Info'
            CONSTRAINT CK_ExploracaoPasso_Impacto CHECK (Impacto IN ('Critical','High','Medium','Low','Info')),
        ColetadoEm        DATETIME2      NOT NULL DEFAULT GETUTCDATE()
    );

    CREATE INDEX IX_RunExploracao_Alvo ON RunExploracao(AlvoId);
    CREATE INDEX IX_ExploracaoPasso_Run ON ExploracaoPasso(RunExploracaoId);
    PRINT 'Tabelas RunExploracao e ExploracaoPasso criadas.';
END
GO
