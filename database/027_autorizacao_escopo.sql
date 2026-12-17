-- ============================================================
-- RAD RadTestSecurity — Escopo declarado e janela de execução (fase 10)
-- Documenta, por alvo, QUEM autorizou o teste, POR QUANTO TEMPO vale essa
-- autorização e EM QUE JANELA DE HORÁRIO as etapas ativas podem rodar.
-- Isto é metadado de autorização, não um enforcement automático ainda — nenhum
-- módulo passou a consultar isto nesta fase (ver commit).
-- ============================================================

IF OBJECT_ID('dbo.AutorizacaoEscopo', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AutorizacaoEscopo
    (
        Id              INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AutorizacaoEscopo PRIMARY KEY,
        AlvoId          INT NOT NULL CONSTRAINT FK_AutorizacaoEscopo_Alvo REFERENCES dbo.Alvo(Id),
        AutorizadoPor   NVARCHAR(200) NOT NULL,
        ValidoDe        DATETIME2(3) NOT NULL,
        ValidoAte       DATETIME2(3) NOT NULL,
        Observacoes     NVARCHAR(MAX) NULL,
        CriadoPorId     INT NOT NULL CONSTRAINT FK_AutorizacaoEscopo_Usuario REFERENCES dbo.Usuario(Id),
        CriadoEm        DATETIME2(3) NOT NULL CONSTRAINT DF_AutorizacaoEscopo_CriadoEm DEFAULT (SYSUTCDATETIME()),
        CONSTRAINT CK_AutorizacaoEscopo_Periodo CHECK (ValidoAte > ValidoDe)
    );
    CREATE INDEX IX_AutorizacaoEscopo_AlvoId ON dbo.AutorizacaoEscopo (AlvoId);
    PRINT 'Tabela dbo.AutorizacaoEscopo criada.';
END
GO

IF OBJECT_ID('dbo.JanelaExecucao', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.JanelaExecucao
    (
        Id          INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_JanelaExecucao PRIMARY KEY,
        AlvoId      INT NOT NULL CONSTRAINT FK_JanelaExecucao_Alvo REFERENCES dbo.Alvo(Id),
        DiaSemana   TINYINT NOT NULL CONSTRAINT CK_JanelaExecucao_DiaSemana CHECK (DiaSemana BETWEEN 0 AND 6), -- 0=domingo
        HoraInicio  TIME NOT NULL,
        HoraFim     TIME NOT NULL,
        CONSTRAINT CK_JanelaExecucao_Periodo CHECK (HoraFim > HoraInicio)
    );
    CREATE INDEX IX_JanelaExecucao_AlvoId ON dbo.JanelaExecucao (AlvoId);
    PRINT 'Tabela dbo.JanelaExecucao criada.';
END
GO
