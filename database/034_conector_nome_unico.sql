-- ============================================================
-- RAD RadTestSecurity — Nome do conector único
-- A 003 passou a semear com IF NOT EXISTS; este índice faz o banco garantir o que o IF só
-- sugere. Fica numa migration própria (e não na 003) para chegar também às bases que já
-- rodaram a 003. Se houver nome repetido, para com erro em vez de criar pela metade.
-- (A chave única que já existia é Conector.Codigo, criada na 002.)
-- ============================================================

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_Conector_Nome' AND object_id = OBJECT_ID('dbo.Conector'))
BEGIN
    IF EXISTS (SELECT Nome FROM dbo.Conector GROUP BY Nome HAVING COUNT(*) > 1)
        THROW 50034, 'dbo.Conector tem Nome repetido: resolva os duplicados antes de criar UX_Conector_Nome.', 1;
    CREATE UNIQUE INDEX UX_Conector_Nome ON dbo.Conector (Nome);
    PRINT 'Índice UX_Conector_Nome criado.';
END
GO
