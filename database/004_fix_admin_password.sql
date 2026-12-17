USE RAD_RadTestSecurity;
GO

-- Senha inicial: definida localmente (nao versionada).
UPDATE Usuario
SET SenhaHash = '$2a$11$u7gpwru1KUKiShZWoFfRL.d9K.fXOz3qxGU3LfwnrOB9TkBuTojZK',
    AlteradoEm = GETUTCDATE()
WHERE Email = 'admin@radinfo.com.br';
GO

PRINT 'Senha do admin atualizada.';
GO
