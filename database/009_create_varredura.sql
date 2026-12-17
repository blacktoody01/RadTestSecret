-- ============================================================
-- RAD RadTestSecurity — Varredura pré-produção (orquestrada)
-- Roda as etapas em sequência e dá o veredito de liberação.
-- Execute APÓS 008_create_arquivos_sensiveis.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF OBJECT_ID('PoliticaVarredura', 'U') IS NULL
BEGIN
    CREATE TABLE PoliticaVarredura (
        Id                      INT IDENTITY(1,1) PRIMARY KEY,
        Nome                    NVARCHAR(64)   NOT NULL UNIQUE,
        ScoreMinimoCheckagem    INT            NOT NULL DEFAULT 80,
        AltoBloqueia            BIT            NOT NULL DEFAULT 1,   -- achado High (fora do DAST) reprova
        MaxDastHigh             INT            NOT NULL DEFAULT 2,   -- até N alertas High do DAST viram ressalva
        MaxTaxaErroCarga        DECIMAL(5,2)   NOT NULL DEFAULT 2.00,
        MaxP95Ms                INT            NOT NULL DEFAULT 2000,
        RodarArquivos           BIT            NOT NULL DEFAULT 1,
        RodarCheckagem          BIT            NOT NULL DEFAULT 1,
        RodarValidacao          BIT            NOT NULL DEFAULT 1,
        RodarSqliLab            BIT            NOT NULL DEFAULT 1,   -- sempre modo SELECT
        RodarDast               BIT            NOT NULL DEFAULT 1,
        RodarCarga              BIT            NOT NULL DEFAULT 1,   -- sempre perfil Fumaça
        EtapaFalhaBloqueia      BIT            NOT NULL DEFAULT 0,   -- etapa que não rodou reprova (senão é ressalva)
        PararNoPrimeiroBloqueio BIT            NOT NULL DEFAULT 0,
        AlteradoEm              DATETIME2      NULL,
        AlteradoPorId           INT            NULL REFERENCES Usuario(Id)
    );

    INSERT INTO PoliticaVarredura (Nome) VALUES ('Padrão');
    PRINT 'Tabela PoliticaVarredura criada com a política Padrão.';
END
GO

IF OBJECT_ID('RunVarredura', 'U') IS NULL
BEGIN
    CREATE TABLE RunVarredura (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId              INT            NOT NULL REFERENCES Alvo(Id),
        PoliticaId          INT            NOT NULL REFERENCES PoliticaVarredura(Id),
        PoliticaJson        NVARCHAR(MAX)  NOT NULL,   -- cópia da política usada (a política pode mudar depois)
        Versao              NVARCHAR(64)   NULL,       -- versão/build que está indo para produção
        Origem              NVARCHAR(16)   NOT NULL DEFAULT 'Manual'
            CONSTRAINT CK_RunVarredura_Origem CHECK (Origem IN ('Manual','CI')),
        Status              NVARCHAR(16)   NOT NULL DEFAULT 'Aguardando'
            CONSTRAINT CK_RunVarredura_Status CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado')),
        Progresso           INT            NOT NULL DEFAULT 0,
        EtapaAtual          NVARCHAR(16)   NULL,
        Veredito            NVARCHAR(16)   NULL
            CONSTRAINT CK_RunVarredura_Veredito CHECK (Veredito IN ('Aprovado','Ressalvas','Reprovado')),
        Bloqueios           INT            NOT NULL DEFAULT 0,
        Ressalvas           INT            NOT NULL DEFAULT 0,
        Aceitos             INT            NOT NULL DEFAULT 0,
        MotivosJson         NVARCHAR(MAX)  NULL,
        ResumoNarrativa     NVARCHAR(MAX)  NULL,
        IniciadoEm          DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ConcluidoEm         DATETIME2      NULL,
        IniciadoPorId       INT            NOT NULL REFERENCES Usuario(Id)
    );

    CREATE TABLE VarreduraEtapa (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        RunVarreduraId      INT            NOT NULL REFERENCES RunVarredura(Id) ON DELETE CASCADE,
        Ordem               INT            NOT NULL,
        Tipo                NVARCHAR(16)   NOT NULL
            CONSTRAINT CK_VarreduraEtapa_Tipo CHECK (Tipo IN ('Arquivos','Checkagem','Validacao','SqliLab','Dast','Carga')),
        RunId               INT            NULL,       -- run do módulo (RunArquivos, RunCheckagem...)
        Status              NVARCHAR(16)   NOT NULL DEFAULT 'Pendente'
            CONSTRAINT CK_VarreduraEtapa_Status CHECK (Status IN ('Pendente','Rodando','Concluido','Erro','Pulada','Cancelado')),
        Resumo              NVARCHAR(1024) NULL,
        Bloqueios           INT            NOT NULL DEFAULT 0,
        Ressalvas           INT            NOT NULL DEFAULT 0,
        IniciadoEm          DATETIME2      NULL,
        ConcluidoEm         DATETIME2      NULL
    );

    CREATE INDEX IX_RunVarredura_AlvoId ON RunVarredura(AlvoId);
    CREATE INDEX IX_VarreduraEtapa_Run ON VarreduraEtapa(RunVarreduraId);
    PRINT 'Tabelas RunVarredura e VarreduraEtapa criadas.';
END
GO

-- Aceite de risco: um achado conhecido deixa de reprovar, com justificativa e prazo.
IF OBJECT_ID('ExcecaoAchado', 'U') IS NULL
BEGIN
    CREATE TABLE ExcecaoAchado (
        Id                  INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId              INT            NOT NULL REFERENCES Alvo(Id),
        Etapa               NVARCHAR(16)   NOT NULL,
        Chave               NVARCHAR(512)  NOT NULL,   -- identifica o achado dentro da etapa
        Titulo              NVARCHAR(256)  NOT NULL,
        Justificativa       NVARCHAR(1024) NOT NULL,
        ValidaAte           DATETIME2      NULL,       -- NULL = sem prazo (evite)
        Ativa               BIT            NOT NULL DEFAULT 1,
        CriadoEm            DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        CriadoPorId         INT            NOT NULL REFERENCES Usuario(Id),
        RevogadoEm          DATETIME2      NULL,
        RevogadoPorId       INT            NULL REFERENCES Usuario(Id)
    );

    CREATE INDEX IX_ExcecaoAchado_Alvo ON ExcecaoAchado(AlvoId, Etapa);
    PRINT 'Tabela ExcecaoAchado criada.';
END
GO
