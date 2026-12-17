-- ============================================================
-- RAD RadTestSecurity — Escopo de saída por alvo (fase 3)
-- Base para o RadHttp: todo destino de saída passa por EscopoAlvo.ValidarAsync.
-- ============================================================

IF COL_LENGTH('dbo.Alvo', 'PermitirPrivados') IS NULL
    ALTER TABLE dbo.Alvo ADD PermitirPrivados BIT NOT NULL CONSTRAINT DF_Alvo_Privados DEFAULT (0);
GO
IF COL_LENGTH('dbo.Alvo', 'IgnorarCertificado') IS NULL
    ALTER TABLE dbo.Alvo ADD IgnorarCertificado BIT NOT NULL CONSTRAINT DF_Alvo_IgnCert DEFAULT (0);
GO
IF COL_LENGTH('dbo.Alvo', 'MaxBytesResposta') IS NULL
    ALTER TABLE dbo.Alvo ADD MaxBytesResposta INT NOT NULL CONSTRAINT DF_Alvo_MaxBytes DEFAULT (2097152);
GO

IF OBJECT_ID('dbo.AlvoHostPermitido', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AlvoHostPermitido
    (
        Id      INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AlvoHostPermitido PRIMARY KEY,
        AlvoId  INT NOT NULL CONSTRAINT FK_AlvoHostPermitido_Alvo REFERENCES dbo.Alvo(Id),
        Host    VARCHAR(255) NOT NULL,
        CONSTRAINT UQ_AlvoHostPermitido UNIQUE (AlvoId, Host)
    );
    PRINT 'Tabela dbo.AlvoHostPermitido criada.';
END
GO

-- Todo alvo existente ganha o próprio host como permitido (evita quebrar cadastro).
-- Tira o esquema, depois corta no primeiro "/", ":" ou "?" (o que vier antes) para sobrar só o host.
WITH SemEsquema AS (
    SELECT a.Id,
           REPLACE(REPLACE(a.UrlBase, 'https://', ''), 'http://', '') AS Resto
    FROM dbo.Alvo a
    WHERE a.UrlBase IS NOT NULL AND LEN(a.UrlBase) > 0
)
INSERT INTO dbo.AlvoHostPermitido (AlvoId, Host)
SELECT s.Id,
       LOWER(LEFT(s.Resto,
           CASE WHEN PATINDEX('%[:/?]%', s.Resto + '/') = 0
                THEN LEN(s.Resto)
                ELSE PATINDEX('%[:/?]%', s.Resto + '/') - 1
           END))
FROM SemEsquema s
WHERE NOT EXISTS (SELECT 1 FROM dbo.AlvoHostPermitido h WHERE h.AlvoId = s.Id);
GO
