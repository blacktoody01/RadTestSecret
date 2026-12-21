-- ============================================================
-- RAD RadTestSecurity — Baseline de resposta e soft-404 (bloco A de fidelidade)
-- Um caminho inexistente é sondado por run; a resposta dele é o baseline do alvo.
-- Resposta igual ao baseline é soft-404 (SPA devolvendo index.html com 200).
-- Observação: a numeração segue a especificação (029); não existem 024 nem 028.
-- RunId é BIGINT como na especificação; os runs do código são INT (cabe sem perda).
-- ============================================================

IF OBJECT_ID('dbo.RunBaseline','U') IS NULL
CREATE TABLE dbo.RunBaseline
(
    Id           BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_RunBaseline PRIMARY KEY,
    RunId        BIGINT NOT NULL,
    Caminho      VARCHAR(80) NOT NULL,
    Status       INT NOT NULL,
    HashCorpo    CHAR(64) NOT NULL,
    Tamanho      INT NOT NULL,
    ContentType  VARCHAR(150) NULL,
    CriadoEm     DATETIME2(3) NOT NULL CONSTRAINT DF_RunBaseline_Criado DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT UQ_RunBaseline UNIQUE (RunId, Caminho)
);
GO
