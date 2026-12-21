-- ============================================================
-- RAD RadTestSecurity — Status Incompleto dos runs (bloco E de fidelidade, E.3)
-- Não está na especificação: ela manda encerrar com status Incompleto quando o orçamento
-- de requisições esgota, mas os CHECK de status dos runs não aceitavam esse valor.
-- Estende só os runs dos módulos que consomem orçamento (Checagem, Arquivos) e a etapa
-- da varredura, para o veredito enxergar a etapa como não concluída (nunca Aprovado).
-- ============================================================

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RunCheck_Status'
           AND parent_object_id = OBJECT_ID('dbo.RunCheckagem') AND definition NOT LIKE '%Incompleto%')
    ALTER TABLE dbo.RunCheckagem DROP CONSTRAINT CK_RunCheck_Status;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RunCheck_Status'
               AND parent_object_id = OBJECT_ID('dbo.RunCheckagem'))
    ALTER TABLE dbo.RunCheckagem ADD CONSTRAINT CK_RunCheck_Status
        CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado','Incompleto'));
GO

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RunArquivos_Status'
           AND parent_object_id = OBJECT_ID('dbo.RunArquivos') AND definition NOT LIKE '%Incompleto%')
    ALTER TABLE dbo.RunArquivos DROP CONSTRAINT CK_RunArquivos_Status;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_RunArquivos_Status'
               AND parent_object_id = OBJECT_ID('dbo.RunArquivos'))
    ALTER TABLE dbo.RunArquivos ADD CONSTRAINT CK_RunArquivos_Status
        CHECK (Status IN ('Aguardando','Rodando','Concluido','Erro','Cancelado','Incompleto'));
GO

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_VarreduraEtapa_Status'
           AND parent_object_id = OBJECT_ID('dbo.VarreduraEtapa') AND definition NOT LIKE '%Incompleto%')
    ALTER TABLE dbo.VarreduraEtapa DROP CONSTRAINT CK_VarreduraEtapa_Status;
GO
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_VarreduraEtapa_Status'
               AND parent_object_id = OBJECT_ID('dbo.VarreduraEtapa'))
    ALTER TABLE dbo.VarreduraEtapa ADD CONSTRAINT CK_VarreduraEtapa_Status
        CHECK (Status IN ('Pendente','Rodando','Concluido','Erro','Pulada','Cancelado','Incompleto'));
GO
