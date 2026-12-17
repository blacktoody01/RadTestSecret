-- ============================================================
-- RAD RadTestSecurity — Fila persistida com lease
-- Substitui a ConcurrentQueue em memória: sobrevive a restart,
-- permite mais de uma instância da API e dá lugar a retry/backoff (fase 2).
-- ============================================================

-- O índice filtrado (IX_Job_Lease) exige QUOTED_IDENTIFIER ON na sessão.
SET QUOTED_IDENTIFIER ON;
GO

IF OBJECT_ID('dbo.Job', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Job
    (
        Id                 BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Job PRIMARY KEY,
        Tipo               VARCHAR(30)  NOT NULL,
        AlvoId             INT          NULL,
        RunId              BIGINT       NULL,
        Payload            NVARCHAR(MAX) NULL,
        Prioridade         TINYINT      NOT NULL CONSTRAINT DF_Job_Prioridade DEFAULT (5),
        Status             VARCHAR(15)  NOT NULL CONSTRAINT DF_Job_Status DEFAULT ('Aguardando'),
        Tentativas         TINYINT      NOT NULL CONSTRAINT DF_Job_Tentativas DEFAULT (0),
        TentativasMaximas  TINYINT      NOT NULL CONSTRAINT DF_Job_TentativasMax DEFAULT (3),
        AgendadoPara       DATETIME2(3) NULL,
        LeaseAte           DATETIME2(3) NULL,
        Worker             VARCHAR(80)  NULL,
        UltimoErro         NVARCHAR(1000) NULL,
        CriadoEm           DATETIME2(3) NOT NULL CONSTRAINT DF_Job_CriadoEm DEFAULT (SYSUTCDATETIME()),
        IniciadoEm         DATETIME2(3) NULL,
        ConcluidoEm        DATETIME2(3) NULL,
        CONSTRAINT CK_Job_Status CHECK (Status IN
            ('Aguardando','Rodando','Concluido','Erro','Inconclusivo','Cancelado')),
        CONSTRAINT CK_Job_Tipo CHECK (Tipo IN
            ('Check','Dast','Carga','Validacao','SqliLab','Arquivos','Varredura','Recon','Exploracao'))
    );
    PRINT 'Tabela dbo.Job criada.';
END
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Job_Fila' AND object_id=OBJECT_ID('dbo.Job'))
    CREATE INDEX IX_Job_Fila ON dbo.Job (Status, Tipo, Prioridade DESC, AgendadoPara, Id)
        INCLUDE (AlvoId, RunId, Tentativas, TentativasMaximas);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Job_Lease' AND object_id=OBJECT_ID('dbo.Job'))
    CREATE INDEX IX_Job_Lease ON dbo.Job (LeaseAte) WHERE Status = 'Rodando';
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Job_Run' AND object_id=OBJECT_ID('dbo.Job'))
    CREATE INDEX IX_Job_Run ON dbo.Job (RunId);
GO
