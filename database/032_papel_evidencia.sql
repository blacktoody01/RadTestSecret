-- ============================================================
-- RAD RadTestSecurity — Controle negativo obrigatório: papel da evidência (bloco D de fidelidade)
-- Cada evidência de um achado diz o que ela é: Prova, Controle (negativo) ou Baseline.
-- dbo.Evidencia já existe (migration 025, cadeia de hash).
-- ============================================================

IF COL_LENGTH('dbo.Evidencia','Papel') IS NULL
    ALTER TABLE dbo.Evidencia ADD Papel VARCHAR(10) NOT NULL CONSTRAINT DF_Evidencia_Papel DEFAULT ('Prova');
GO
