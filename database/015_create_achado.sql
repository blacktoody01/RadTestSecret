-- ============================================================
-- RAD RadTestSecurity — Achado persistente (ciclo de vida)
-- Achado deixa de ser texto solto no run e vira entidade:
-- dedup entre execuções, confiança, evidência, falso positivo.
-- Execute APÓS 014_carga_status_codes.sql
-- ============================================================

USE RAD_RadTestSecurity;
GO

IF OBJECT_ID('Achado', 'U') IS NULL
BEGIN
    CREATE TABLE Achado (
        Id              INT IDENTITY(1,1) PRIMARY KEY,
        AlvoId          INT            NOT NULL REFERENCES Alvo(Id),
        Etapa           NVARCHAR(16)   NOT NULL,
        Chave           NVARCHAR(512)  NOT NULL,   -- identifica o achado dentro da etapa
        Titulo          NVARCHAR(512)  NOT NULL,
        Severidade      NVARCHAR(16)   NOT NULL
            CONSTRAINT CK_Achado_Severidade CHECK (Severidade IN ('Critical','High','Medium','Low','Info')),
        -- Confirmado = provado (injeção executou, IDOR abriu registro); Provavel = engine
        -- especializada sem prova; Heuristico = julgamento de configuração.
        Confianca       NVARCHAR(16)   NOT NULL DEFAULT 'Heuristico'
            CONSTRAINT CK_Achado_Confianca CHECK (Confianca IN ('Confirmado','Provavel','Heuristico')),
        Status          NVARCHAR(16)   NOT NULL DEFAULT 'Aberto'
            CONSTRAINT CK_Achado_Status CHECK (Status IN ('Aberto','Reincidente','Corrigido','FalsoPositivo','Aceito')),
        Cwe             NVARCHAR(32)   NULL,
        VetorCvss       NVARCHAR(128)  NULL,
        ScoreCvss       DECIMAL(3,1)   NULL,
        Epss            DECIMAL(6,5)   NULL,
        Ocorrencias     INT            NOT NULL DEFAULT 1,
        Evidencia       NVARCHAR(MAX)  NULL,
        Remediacao      NVARCHAR(2048) NULL,
        Referencias     NVARCHAR(2048) NULL,
        PrimeiroRunId   INT            NULL REFERENCES RunVarredura(Id),
        UltimoRunId     INT            NULL REFERENCES RunVarredura(Id),
        PrimeiraVez     DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        UltimaVez       DATETIME2      NOT NULL DEFAULT GETUTCDATE(),
        ResolvidoEm     DATETIME2      NULL,
        ResolvidoPorId  INT            NULL REFERENCES Usuario(Id),
        MotivoStatus    NVARCHAR(1024) NULL
    );

    -- Um achado por alvo+etapa+chave. É isto que impede o mesmo problema de
    -- virar 40 linhas no relatório a cada execução.
    CREATE UNIQUE INDEX UX_Achado_AlvoEtapaChave ON Achado(AlvoId, Etapa, Chave);
    CREATE INDEX IX_Achado_AlvoStatus ON Achado(AlvoId, Status) INCLUDE (Severidade, UltimaVez);
    PRINT 'Tabela Achado criada.';
END
GO

-- Perfil de agressividade da varredura: Passivo (só observa) | Seguro | Completo.
IF COL_LENGTH('RunVarredura', 'Perfil') IS NULL
BEGIN
    ALTER TABLE RunVarredura
        ADD Perfil NVARCHAR(16) NOT NULL
            CONSTRAINT DF_RunVarredura_Perfil DEFAULT 'Completo'
            CONSTRAINT CK_RunVarredura_Perfil CHECK (Perfil IN ('Passivo','Seguro','Completo'));
    PRINT 'Coluna RunVarredura.Perfil criada.';
END
GO

-- O reteste grava Origem = 'Reteste'; a constraint original só aceitava Manual e CI.
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RunVarredura_Origem'
           AND definition NOT LIKE '%Reteste%')
BEGIN
    ALTER TABLE RunVarredura DROP CONSTRAINT CK_RunVarredura_Origem;
    ALTER TABLE RunVarredura ADD CONSTRAINT CK_RunVarredura_Origem
        CHECK (Origem IN ('Manual','CI','Reteste'));
    PRINT 'Constraint RunVarredura.Origem agora aceita Reteste.';
END
GO
