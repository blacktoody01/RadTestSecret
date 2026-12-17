-- ============================================================
-- RAD RadTestSecurity — Reconhecimento (superfície de ataque)
-- Descobre o que existe além da URL cadastrada: subdomínios, DNS,
-- Certificate Transparency, portas, TLS e fingerprint.
-- Execute APÓS 015_create_achado.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

-- Etapa Recon no pipeline de varredura
IF EXISTS (SELECT 1 FROM sys.check_constraints
           WHERE name = 'CK_VarreduraEtapa_Tipo' AND definition NOT LIKE '%Recon%')
BEGIN
    ALTER TABLE VarreduraEtapa DROP CONSTRAINT CK_VarreduraEtapa_Tipo;
    ALTER TABLE VarreduraEtapa ADD CONSTRAINT CK_VarreduraEtapa_Tipo
        CHECK (Tipo IN ('Recon','Arquivos','Checkagem','Validacao','SqliLab','Dast','Carga'));
    PRINT 'Constraint VarreduraEtapa.Tipo agora aceita Recon.';
END
GO

-- Política: liga/desliga o recon
IF COL_LENGTH('PoliticaVarredura', 'RodarRecon') IS NULL
BEGIN
    ALTER TABLE PoliticaVarredura
        ADD RodarRecon BIT NOT NULL CONSTRAINT DF_PoliticaVarredura_RodarRecon DEFAULT 1;
    PRINT 'Coluna PoliticaVarredura.RodarRecon criada.';
END
GO

IF OBJECT_ID('RunRecon', 'U') IS NULL
BEGIN
    CREATE TABLE RunRecon (
        Id              INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
        Profundidade    NVARCHAR(16)   NOT NULL
            CONSTRAINT CK_RunRecon_Profundidade CHECK (Profundidade IN ('Basico','Padrao','Amplo')),
        Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunRecon_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso       INT            NOT NULL DEFAULT 0,
        HostPrincipal   NVARCHAR(255)  NULL,
        IpPrincipal     NVARCHAR(64)   NULL,
        TotalItens      INT            NOT NULL DEFAULT 0,
        ResumoNarrativa NVARCHAR(MAX)  NULL,
        IniciadoEm      DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm     DATETIME2      NULL,
        IniciadoPorId   INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE ReconItem (
        Id              INT IDENTITY(1,1) PRIMARY KEY,
        RunReconId      INT            NOT NULL REFERENCES RunRecon(Id) ON DELETE CASCADE,
        Tipo            NVARCHAR(24)   NOT NULL
            CONSTRAINT CK_ReconItem_Tipo CHECK (Tipo IN
                ('Subdominio','Porta','Servico','Tls','Dns','Transparencia',
                 'ArquivoPadrao','Tecnologia','Painel','Cabecalho')),
        Chave           NVARCHAR(512)  NOT NULL,
        Valor           NVARCHAR(1024) NULL,
        Detalhe         NVARCHAR(2048) NULL,
        Severidade      NVARCHAR(16)   NOT NULL DEFAULT 'Info'
            CONSTRAINT CK_ReconItem_Severidade CHECK (Severidade IN ('Critical','High','Medium','Low','Info')),
        Evidencia       NVARCHAR(2048) NULL
    );

    CREATE INDEX IX_RunRecon_Alvo ON RunRecon(AlvoId);
    CREATE INDEX IX_ReconItem_Run ON ReconItem(RunReconId);
    PRINT 'Tabelas RunRecon e ReconItem criadas.';
END
GO
