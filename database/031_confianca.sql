-- ============================================================
-- RAD RadTestSecurity — Confiança e confirmação dupla (bloco C de fidelidade)
-- Divergências da especificação com o banco real, e a adaptação mínima feita aqui:
--  * dbo.Achado.Confianca JÁ EXISTE (migration 015: NVARCHAR(16), default 'Heuristico',
--    CHECK em Confirmado/Provavel/Heuristico). O ADD da spec é mantido (vira no-op) e o
--    CHECK é refeito para aceitar também 'Suspeita'. O default existente não é trocado.
--  * dbo.Achado não tinha coluna Situacao, que o índice da spec inclui e o bloco D usa
--    para a marca SemControle: a coluna é criada aqui (NULL = sem marca).
-- ============================================================

IF COL_LENGTH('dbo.Achado','Confianca') IS NULL
    ALTER TABLE dbo.Achado ADD Confianca VARCHAR(12) NOT NULL CONSTRAINT DF_Achado_Conf DEFAULT ('Suspeita');
GO

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Achado_Confianca'
           AND parent_object_id = OBJECT_ID('dbo.Achado')
           AND definition NOT LIKE '%Suspeita%')
    ALTER TABLE dbo.Achado DROP CONSTRAINT CK_Achado_Confianca;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_Achado_Confianca'
               AND parent_object_id = OBJECT_ID('dbo.Achado'))
    ALTER TABLE dbo.Achado ADD CONSTRAINT CK_Achado_Confianca
        CHECK (Confianca IN ('Confirmado','Provavel','Heuristico','Suspeita'));
GO

IF COL_LENGTH('dbo.Achado','Situacao') IS NULL
    ALTER TABLE dbo.Achado ADD Situacao VARCHAR(20) NULL;
GO

-- índice para o veredito só olhar Confirmado
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Achado_Confirmado' AND object_id=OBJECT_ID('dbo.Achado'))
    CREATE INDEX IX_Achado_Confirmado ON dbo.Achado (AlvoId, Severidade) INCLUDE (Confianca, Situacao);
GO
