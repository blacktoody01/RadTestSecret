-- ============================================================
-- RAD RadTestSecurity — Fidelidade D.3 (Arquivos): três evidências por achado do site
-- Baseline (caminho aleatório do run), Controle (caminho inexistente) e Prova (o arquivo),
-- já mascaradas, mais a confiança decidida no módulo (Confirmado/Suspeita) e o motivo.
-- Só são gravadas com Fidelidade:Arquivos ligado; com a flag desligada o INSERT antigo
-- não usa estas colunas. Idempotente.
-- ============================================================

IF COL_LENGTH('dbo.AchadoArquivo', 'Confianca') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD Confianca VARCHAR(20) NULL;
IF COL_LENGTH('dbo.AchadoArquivo', 'MotivoConfianca') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD MotivoConfianca NVARCHAR(200) NULL;
IF COL_LENGTH('dbo.AchadoArquivo', 'EvidenciaBaseline') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD EvidenciaBaseline NVARCHAR(2000) NULL;
IF COL_LENGTH('dbo.AchadoArquivo', 'EvidenciaControle') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD EvidenciaControle NVARCHAR(2000) NULL;
IF COL_LENGTH('dbo.AchadoArquivo', 'EvidenciaProva') IS NULL
    ALTER TABLE dbo.AchadoArquivo ADD EvidenciaProva NVARCHAR(2000) NULL;
GO

IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_AchadoArquivo_Confianca')
    ALTER TABLE dbo.AchadoArquivo ADD CONSTRAINT CK_AchadoArquivo_Confianca
        CHECK (Confianca IS NULL OR Confianca IN ('Confirmado','Suspeita'));
GO
