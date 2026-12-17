-- ============================================================
-- RAD RadTestSecurity — Criação do banco
-- Servidor: localhost
-- Execute este script conectado como sysadmin ou dbcreator
-- ============================================================

USE master;
GO

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'RAD_RadTestSecurity')
BEGIN
    CREATE DATABASE RAD_RadTestSecurity
        COLLATE Latin1_General_CI_AI;
    PRINT 'Banco RAD_RadTestSecurity criado com sucesso.';
END
ELSE
BEGIN
    PRINT 'Banco RAD_RadTestSecurity já existe — nenhuma alteração feita.';
END
GO
