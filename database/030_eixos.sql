-- ============================================================
-- RAD RadTestSecurity — Matriz de autenticação: eixo por resultado (bloco B de fidelidade)
-- Cada resultado passa a dizer em que identidade rodou (Anonimo | PerfilA | PerfilB).
-- Adaptação de nomes da especificação para as tabelas reais:
--   CheckagemResultado -> ResultadoControle
--   AchadoSqli         -> ResultadoSqliLab
--   ResultadoValidacao, AchadoArquivo e AlertaDast já têm esses nomes.
-- "Situacao ganha NaoAplicavel e Incompleto": a situação do resultado de controle é a
-- coluna ResultadoControle.Status (NVARCHAR(8), pequena demais para 'NaoAplicavel'):
-- alarga para NVARCHAR(16) e refaz o CHECK com os dois valores novos.
-- ============================================================

IF COL_LENGTH('dbo.ResultadoControle','Eixo') IS NULL
    ALTER TABLE dbo.ResultadoControle ADD Eixo VARCHAR(10) NULL;
GO
IF COL_LENGTH('dbo.ResultadoControle','NaoAplicavelMotivo') IS NULL
    ALTER TABLE dbo.ResultadoControle ADD NaoAplicavelMotivo VARCHAR(200) NULL;
GO

IF COL_LENGTH('dbo.ResultadoValidacao','Eixo') IS NULL
    ALTER TABLE dbo.ResultadoValidacao ADD Eixo VARCHAR(10) NULL;
GO
IF COL_LENGTH('dbo.ResultadoSqliLab','Eixo') IS NULL
    ALTER TABLE dbo.ResultadoSqliLab ADD Eixo VARCHAR(10) NULL;
GO
IF COL_LENGTH('dbo.AchadoArquivo','Eixo') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD Eixo VARCHAR(10) NULL;
GO
IF COL_LENGTH('dbo.AlertaDast','Eixo') IS NULL
    ALTER TABLE dbo.AlertaDast ADD Eixo VARCHAR(10) NULL;
GO

-- Situacao (ResultadoControle.Status) ganha NaoAplicavel e Incompleto.
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RC_Status'
           AND parent_object_id = OBJECT_ID('dbo.ResultadoControle')
           AND definition NOT LIKE '%NaoAplicavel%')
    ALTER TABLE dbo.ResultadoControle DROP CONSTRAINT CK_RC_Status;
GO
IF COL_LENGTH('dbo.ResultadoControle','Status') < 32   -- NVARCHAR(16) = 32 bytes
    ALTER TABLE dbo.ResultadoControle ALTER COLUMN Status NVARCHAR(16) NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RC_Status'
               AND parent_object_id = OBJECT_ID('dbo.ResultadoControle'))
    ALTER TABLE dbo.ResultadoControle ADD CONSTRAINT CK_RC_Status
        CHECK (Status IN ('Passou','Falhou','Aviso','Pulado','NaoAplicavel','Incompleto'));
GO
