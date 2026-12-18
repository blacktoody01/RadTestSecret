-- ============================================================
-- RAD RadTestSecurity — Procedures da fila de jobs (dbo.Job)
-- Execute APÓS 018_create_job_queue.sql
-- ============================================================

-- QUOTED_IDENTIFIER fica gravado na procedure no momento da criação (não vem da sessão de quem
-- chama depois). Job_Reservar faz UPDATE contra a tabela que tem o índice filtrado IX_Job_Lease,
-- e isso exige QUOTED_IDENTIFIER ON — sem isto aqui, toda reserva de job falha com erro 1934.
SET QUOTED_IDENTIFIER ON;
GO

CREATE OR ALTER PROCEDURE dbo.Job_Reservar
    @Tipo VARCHAR(30), @Worker VARCHAR(80), @LeaseMinutos INT = 10
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @agora DATETIME2(3) = SYSUTCDATETIME();

    ;WITH proximo AS
    (
        SELECT TOP (1) *
        FROM dbo.Job WITH (READPAST, ROWLOCK, UPDLOCK)
        WHERE Tipo = @Tipo
          AND Status = 'Aguardando'
          AND (AgendadoPara IS NULL OR AgendadoPara <= @agora)
        ORDER BY Prioridade DESC, Id
    )
    UPDATE proximo
       SET Status     = 'Rodando',
           IniciadoEm = @agora,
           Worker     = @Worker,
           LeaseAte   = DATEADD(MINUTE, @LeaseMinutos, @agora),
           Tentativas = Tentativas + 1
    OUTPUT inserted.Id, inserted.Tipo, inserted.AlvoId, inserted.RunId, inserted.Payload,
           inserted.Tentativas, inserted.TentativasMaximas;
END
GO

CREATE OR ALTER PROCEDURE dbo.Job_Concluir
    @Id BIGINT, @Status VARCHAR(15), @Erro NVARCHAR(1000) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.Job
       SET Status = @Status, UltimoErro = @Erro,
           ConcluidoEm = SYSUTCDATETIME(), LeaseAte = NULL
     WHERE Id = @Id AND Status = 'Rodando';
END
GO

-- Falha com backoff exponencial + jitter. Esgotou as tentativas -> Inconclusivo
-- (não Erro: indisponibilidade do alvo não deve reprovar ninguém sozinha).
CREATE OR ALTER PROCEDURE dbo.Job_Falhar
    @Id BIGINT, @Erro NVARCHAR(1000), @BackoffBaseSegundos INT = 15
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @tentativas TINYINT, @max TINYINT, @atraso INT;

    SELECT @tentativas = Tentativas, @max = TentativasMaximas FROM dbo.Job WHERE Id = @Id;

    IF @tentativas >= @max
        UPDATE dbo.Job SET Status='Inconclusivo', UltimoErro=@Erro,
               ConcluidoEm=SYSUTCDATETIME(), LeaseAte=NULL WHERE Id=@Id;
    ELSE
    BEGIN
        SET @atraso = @BackoffBaseSegundos * POWER(2, @tentativas - 1);
        SET @atraso = @atraso + ABS(CHECKSUM(NEWID())) % (@atraso / 2 + 1);
        UPDATE dbo.Job SET Status='Aguardando', UltimoErro=@Erro, LeaseAte=NULL,
               AgendadoPara = DATEADD(SECOND, @atraso, SYSUTCDATETIME()) WHERE Id=@Id;
    END
END
GO

CREATE OR ALTER PROCEDURE dbo.Job_ReenfileirarVencidos @Lote INT = 200
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE TOP (@Lote) dbo.Job
       SET Status='Aguardando', LeaseAte=NULL
     WHERE Status='Rodando' AND LeaseAte < SYSUTCDATETIME();
END
GO

CREATE OR ALTER PROCEDURE dbo.Job_CancelarPorRun @RunId BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.Job SET Status='Cancelado', ConcluidoEm=SYSUTCDATETIME(), LeaseAte=NULL
     WHERE RunId=@RunId AND Status IN ('Aguardando','Rodando');
END
GO

-- Trava de 1 carga por alvo (fase 1.6): um segundo job de Carga para o mesmo alvo
-- não roda em paralelo com o que já está Rodando.
CREATE OR ALTER PROCEDURE dbo.Job_TemCargaAtiva @AlvoId INT, @ExcetoId BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM dbo.Job
         WHERE Tipo = 'Carga' AND AlvoId = @AlvoId AND Status = 'Rodando' AND Id <> @ExcetoId
    ) THEN 1 ELSE 0 END AS TemAtiva;
END
GO

-- Reagenda um job que o próprio worker decidiu adiar (ex.: carga do mesmo alvo já rodando),
-- sem contar como tentativa nem como falha.
CREATE OR ALTER PROCEDURE dbo.Job_Reagendar @Id BIGINT, @AgendadoPara DATETIME2(3)
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE dbo.Job
       SET Status = 'Aguardando', LeaseAte = NULL, AgendadoPara = @AgendadoPara,
           Tentativas = CASE WHEN Tentativas > 0 THEN Tentativas - 1 ELSE 0 END
     WHERE Id = @Id AND Status = 'Rodando';
END
GO
