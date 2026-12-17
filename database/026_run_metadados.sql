-- ============================================================
-- RAD RadTestSecurity — Metadados de reprodutibilidade (fase 8)
-- Não existe uma tabela Run única (cada módulo tem a sua: RunDast, RunCarga,
-- RunValidacao...), então em vez de duplicar as mesmas 6 colunas em 9 tabelas,
-- isto é uma tabela companheira chaveada por (RunTipo, RunId) — mesma ideia do
-- TipoJob da fase 1, reaproveitada aqui.
-- ============================================================

IF OBJECT_ID('dbo.RunMetadados', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.RunMetadados
    (
        RunTipo           VARCHAR(20) NOT NULL,
        RunId             INT NOT NULL,
        FerramentaVersao  VARCHAR(50) NULL,
        CommitSha         VARCHAR(40) NULL,
        ZapVersao         VARCHAR(20) NULL,
        RulesetVersao     VARCHAR(50) NULL,
        Seed              BIGINT NULL,
        NivelAgressividade VARCHAR(20) NULL,
        CriadoEm          DATETIME2(3) NOT NULL CONSTRAINT DF_RunMetadados_CriadoEm DEFAULT (SYSUTCDATETIME()),
        CONSTRAINT PK_RunMetadados PRIMARY KEY (RunTipo, RunId)
    );
    PRINT 'Tabela dbo.RunMetadados criada.';
END
GO
