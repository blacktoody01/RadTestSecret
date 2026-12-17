-- ============================================================
-- RAD RadTestSecurity — Criação das tabelas
-- Execute APÓS 001_create_database.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

-- ============================================================
-- AUTENTICAÇÃO E USUÁRIOS
-- ============================================================

IF OBJECT_ID('Usuario', 'U') IS NULL
CREATE TABLE Usuario (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Nome          NVARCHAR(128)  NOT NULL,
    Email         NVARCHAR(256)  NOT NULL UNIQUE,
    SenhaHash     NVARCHAR(512)  NOT NULL,     -- BCrypt
    Papel         NVARCHAR(16)   NOT NULL       -- Viewer | Analista | Admin
        CONSTRAINT CK_Usuario_Papel CHECK (Papel IN ('Viewer','Analista','Admin')),
    Ativo         BIT            NOT NULL DEFAULT 1,
    CriadoEm     DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
    AlteradoEm   DATETIME2      NULL
);
GO

-- ============================================================
-- CONECTORES E ALVOS
-- ============================================================

IF OBJECT_ID('Conector', 'U') IS NULL
CREATE TABLE Conector (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Codigo        NVARCHAR(64)   NOT NULL UNIQUE,  -- GestaoDesconto | Generico
    Nome          NVARCHAR(128)  NOT NULL,
    Descricao     NVARCHAR(512)  NULL,
    Ativo         BIT            NOT NULL DEFAULT 1
);
GO

IF OBJECT_ID('Alvo', 'U') IS NULL
CREATE TABLE Alvo (
    Id                      INT IDENTITY(1,1) PRIMARY KEY,
    Nome                    NVARCHAR(128)  NOT NULL,
    CodigoInterno           NVARCHAR(64)   NOT NULL UNIQUE,
    UrlBase                 NVARCHAR(512)  NOT NULL,
    Ambiente                NVARCHAR(16)   NOT NULL
        CONSTRAINT CK_Alvo_Ambiente CHECK (Ambiente IN ('Dev','Homolog','Cliente')),
    Tipo                    NVARCHAR(32)   NOT NULL
        CONSTRAINT CK_Alvo_Tipo CHECK (Tipo IN ('ApiEFront','ApiSeparada','FrontEstatico','Generico')),
    ConectorId              INT            NOT NULL REFERENCES Conector(Id),
    HealthPath              NVARCHAR(256)  NOT NULL DEFAULT '/health',
    SwaggerUrl              NVARCHAR(512)  NULL,
    AutorizadoParaCarga     BIT            NOT NULL DEFAULT 0,
    RpsMaximo               INT            NOT NULL DEFAULT 50,
    TokenAutorizacaoDono    NVARCHAR(512)  NULL,       -- quem autorizou
    CredencialLabUsuario    NVARCHAR(256)  NULL,       -- só homolog
    CredencialLabSenhaHash  NVARCHAR(512)  NULL,       -- criptografada (Data Protection), nunca prod
    Ativo                   BIT            NOT NULL DEFAULT 1,
    CriadoEm               DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
    AlteradoEm             DATETIME2      NULL,
    CriadoPorId             INT            NULL REFERENCES Usuario(Id)
);
GO

IF OBJECT_ID('AlvoRota', 'U') IS NULL
CREATE TABLE AlvoRota (
    Id              INT IDENTITY(1,1) PRIMARY KEY,
    AlvoId          INT            NOT NULL REFERENCES Alvo(Id) ON DELETE CASCADE,
    Metodo          NVARCHAR(10)   NOT NULL DEFAULT 'GET',   -- GET|POST|PUT|DELETE
    Caminho         NVARCHAR(512)  NOT NULL,                 -- ex.: /api/descontos
    TipoRota        NVARCHAR(16)   NOT NULL
        CONSTRAINT CK_AlvoRota_Tipo CHECK (TipoRota IN ('Publica','Autenticada')),
    PermiteCarga    BIT            NOT NULL DEFAULT 0,
    PermiteAtaque   BIT            NOT NULL DEFAULT 0,       -- DAST permitido
    Descricao       NVARCHAR(256)  NULL
);
GO

-- ============================================================
-- PLAYBOOKS E CONTROLES
-- ============================================================

IF OBJECT_ID('Playbook', 'U') IS NULL
CREATE TABLE Playbook (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Nome          NVARCHAR(128)  NOT NULL,
    Descricao     NVARCHAR(512)  NULL,
    TipoApp       NVARCHAR(64)   NOT NULL,   -- ApiAspNet | FrontEstatico | Generico | GestaoDesconto
    Ativo         BIT            NOT NULL DEFAULT 1
);
GO

IF OBJECT_ID('PlaybookControle', 'U') IS NULL
CREATE TABLE PlaybookControle (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    PlaybookId    INT            NOT NULL REFERENCES Playbook(Id) ON DELETE CASCADE,
    ControleCodigo NVARCHAR(16)  NOT NULL,   -- HTTP-01, API-01, FRT-01, CFG-01
    Nome          NVARCHAR(256)  NOT NULL,
    Categoria     NVARCHAR(32)   NOT NULL,   -- Http | Api | Front | Config
    Descricao     NVARCHAR(1024) NULL,
    Severidade    NVARCHAR(16)   NOT NULL DEFAULT 'Medium'
        CONSTRAINT CK_PC_Severidade CHECK (Severidade IN ('Critical','High','Medium','Low','Info')),
    Habilitado    BIT            NOT NULL DEFAULT 1,
    Ordem         INT            NOT NULL DEFAULT 0
);
GO

-- ============================================================
-- RUNS DE CHECAGEM DEFENSIVA
-- ============================================================

IF OBJECT_ID('RunCheckagem', 'U') IS NULL
CREATE TABLE RunCheckagem (
    Id              INT IDENTITY(1,1) PRIMARY KEY,
    AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
    PlaybookId      INT            NULL REFERENCES Playbook(Id),
    Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
        CONSTRAINT CK_RunCheck_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
    Progresso       INT            NOT NULL DEFAULT 0,  -- 0-100
    ScoreSeguranca  INT            NULL,                -- 0-100
    IniciadoEm      DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
    ConcluidoEm     DATETIME2      NULL,
    IniciadoPorId   INT            NOT NULL REFERENCES Usuario(Id),
    Observacoes     NVARCHAR(1024) NULL
);
GO

IF OBJECT_ID('ResultadoControle', 'U') IS NULL
CREATE TABLE ResultadoControle (
    Id              BIGINT IDENTITY(1,1) PRIMARY KEY,
    RunCheckagemId  INT            NOT NULL REFERENCES RunCheckagem(Id) ON DELETE CASCADE,
    ControleCodigo  NVARCHAR(16)   NOT NULL,
    NomeControle    NVARCHAR(256)  NOT NULL,
    Categoria       NVARCHAR(32)   NOT NULL,
    Status          NVARCHAR(8)    NOT NULL
        CONSTRAINT CK_RC_Status CHECK (Status IN ('Passou','Falhou','Aviso','Pulado')),
    Detalhe         NVARCHAR(2048) NULL,
    Evidencia       NVARCHAR(MAX)  NULL,
    Recomendacao    NVARCHAR(1024) NULL,
    DuracaoMs       INT            NULL,
    ColetadoEm     DATETIME2      NOT NULL DEFAULT GETUTCDATE()
);
GO

-- ============================================================
-- RUNS DAST (ATAQUE SIMULADO)
-- ============================================================

IF OBJECT_ID('RunDast', 'U') IS NULL
CREATE TABLE RunDast (
    Id              INT IDENTITY(1,1) PRIMARY KEY,
    AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
    Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
        CONSTRAINT CK_RunDast_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
    Progresso       INT            NOT NULL DEFAULT 0,
    ZapContextId    NVARCHAR(64)   NULL,     -- ID do contexto no ZAP daemon
    ZapScanId       NVARCHAR(64)   NULL,
    VetoresSolicitados NVARCHAR(512) NULL,   -- JSON: ["SQLi","XSS","CSRF",...]
    TotalAlertas    INT            NULL,
    AlertasCritical INT            NULL,
    AlertasHigh     INT            NULL,
    AlertasMedium   INT            NULL,
    AlertasLow      INT            NULL,
    IniciadoEm      DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
    ConcluidoEm     DATETIME2      NULL,
    IniciadoPorId   INT            NOT NULL REFERENCES Usuario(Id),
    RelatorioUrl    NVARCHAR(512)  NULL      -- caminho do HTML gerado pelo ZAP
);
GO

IF OBJECT_ID('AlertaDast', 'U') IS NULL
CREATE TABLE AlertaDast (
    Id              BIGINT IDENTITY(1,1) PRIMARY KEY,
    RunDastId       INT            NOT NULL REFERENCES RunDast(Id) ON DELETE CASCADE,
    ZapAlertId      INT            NULL,
    Nome            NVARCHAR(256)  NOT NULL,
    Categoria       NVARCHAR(32)   NOT NULL,  -- SQLi|XSS|CSRF|JWT|IDOR|BizLogic|PathTraversal|Misconfig
    Severidade      NVARCHAR(16)   NOT NULL
        CONSTRAINT CK_AD_Severidade CHECK (Severidade IN ('Critical','High','Medium','Low','Info')),
    Url             NVARCHAR(1024) NOT NULL,
    Parametro       NVARCHAR(256)  NULL,
    Evidencia       NVARCHAR(MAX)  NULL,
    Solucao         NVARCHAR(MAX)  NULL,
    Referencia      NVARCHAR(MAX)  NULL,      -- links OWASP, CWE
    CweId           INT            NULL,
    WascId          INT            NULL,
    CriadoEm       DATETIME2      NOT NULL DEFAULT GETUTCDATE()
);
GO

-- ============================================================
-- RUNS DE CARGA / PERFORMANCE
-- ============================================================

IF OBJECT_ID('RunCarga', 'U') IS NULL
CREATE TABLE RunCarga (
    Id              INT IDENTITY(1,1) PRIMARY KEY,
    AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
    Perfil          NVARCHAR(16)   NOT NULL
        CONSTRAINT CK_RunCarga_Perfil CHECK (Perfil IN ('Fumaca','Homolog','Pico','Custom')),
    Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
        CONSTRAINT CK_RunCarga_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado','Abortado')),
    Progresso       INT            NOT NULL DEFAULT 0,
    VusConfigurado  INT            NOT NULL DEFAULT 5,
    VusMaximo       INT            NOT NULL DEFAULT 5,
    DuracaoSegundos INT            NOT NULL DEFAULT 60,
    LimiarAbortErro DECIMAL(5,2)   NOT NULL DEFAULT 10.00,  -- % de erros para abortar
    TotalRequests   BIGINT         NULL,
    TaxaErro        DECIMAL(5,2)   NULL,
    RpsMedio        DECIMAL(10,2)  NULL,
    LatenciaP50Ms   INT            NULL,
    LatenciaP95Ms   INT            NULL,
    LatenciaP99Ms   INT            NULL,
    Abortado        BIT            NOT NULL DEFAULT 0,
    MotivoAbort     NVARCHAR(512)  NULL,
    IniciadoEm      DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
    ConcluidoEm     DATETIME2      NULL,
    IniciadoPorId   INT            NOT NULL REFERENCES Usuario(Id),
    ConfirmouProducao BIT          NOT NULL DEFAULT 0
);
GO

IF OBJECT_ID('AmostraLatencia', 'U') IS NULL
CREATE TABLE AmostraLatencia (
    Id          BIGINT IDENTITY(1,1) PRIMARY KEY,
    RunCargaId  INT         NOT NULL REFERENCES RunCarga(Id) ON DELETE CASCADE,
    Segundo     INT         NOT NULL,    -- segundo relativo ao início
    P50Ms       INT         NOT NULL,
    P95Ms       INT         NOT NULL,
    P99Ms       INT         NOT NULL,
    Rps         DECIMAL(10,2) NOT NULL,
    TaxaErro    DECIMAL(5,2)  NOT NULL,
    ColetadoEm DATETIME2   NOT NULL DEFAULT GETUTCDATE()
);
GO

-- ============================================================
-- AUDITORIA
-- ============================================================

IF OBJECT_ID('AuditLog', 'U') IS NULL
CREATE TABLE AuditLog (
    Id          BIGINT IDENTITY(1,1) PRIMARY KEY,
    UsuarioId   INT            NULL REFERENCES Usuario(Id),
    UsuarioEmail NVARCHAR(256) NULL,
    Acao        NVARCHAR(128)  NOT NULL,   -- IniciarCheckagem, IniciarDast, IniciarCarga, etc.
    AlvoId      INT            NULL REFERENCES Alvo(Id),
    AlvoNome    NVARCHAR(128)  NULL,
    RunId       INT            NULL,
    RunTipo     NVARCHAR(16)   NULL,       -- Checkagem | Dast | Carga
    Ip          NVARCHAR(64)   NULL,
    Detalhes    NVARCHAR(MAX)  NULL,
    OcorreuEm  DATETIME2      NOT NULL DEFAULT GETUTCDATE()
);
GO

-- ============================================================
-- CONFIGURAÇÕES DO SISTEMA
-- ============================================================

IF OBJECT_ID('Configuracao', 'U') IS NULL
CREATE TABLE Configuracao (
    Chave   NVARCHAR(128) PRIMARY KEY,
    Valor   NVARCHAR(1024) NOT NULL,
    Descricao NVARCHAR(512) NULL,
    AlteradoEm DATETIME2   NULL,
    AlteradoPorId INT       NULL REFERENCES Usuario(Id)
);
GO

-- ============================================================
-- ÍNDICES DE PERFORMANCE
-- ============================================================

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_RunCheckagem_AlvoId')
    CREATE NONCLUSTERED INDEX IX_RunCheckagem_AlvoId ON RunCheckagem(AlvoId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_RunDast_AlvoId')
    CREATE NONCLUSTERED INDEX IX_RunDast_AlvoId ON RunDast(AlvoId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_RunCarga_AlvoId')
    CREATE NONCLUSTERED INDEX IX_RunCarga_AlvoId ON RunCarga(AlvoId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AlertaDast_RunDastId')
    CREATE NONCLUSTERED INDEX IX_AlertaDast_RunDastId ON AlertaDast(RunDastId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AlertaDast_Severidade')
    CREATE NONCLUSTERED INDEX IX_AlertaDast_Severidade ON AlertaDast(Severidade);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ResultadoControle_Run')
    CREATE NONCLUSTERED INDEX IX_ResultadoControle_Run ON ResultadoControle(RunCheckagemId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AmostraLatencia_Run')
    CREATE NONCLUSTERED INDEX IX_AmostraLatencia_Run ON AmostraLatencia(RunCargaId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AuditLog_OcorreuEm')
    CREATE NONCLUSTERED INDEX IX_AuditLog_OcorreuEm ON AuditLog(OcorreuEm DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AlvoRota_AlvoId')
    CREATE NONCLUSTERED INDEX IX_AlvoRota_AlvoId ON AlvoRota(AlvoId);
GO

PRINT 'Tabelas criadas com sucesso no banco RAD_RadTestSecurity.';
GO
