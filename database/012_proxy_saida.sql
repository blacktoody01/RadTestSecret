-- ============================================================
-- Proxy residencial de saída (opcional) para o tráfego de teste.
--
-- Quando ligado, as requisições que o RadTest faz CONTRA O ALVO saem
-- por um proxy residencial (gateway do provedor). Como esses provedores
-- trocam o IP de saída a cada conexão, isso permite comprovar se o
-- rate limit POR IP do alvo (ex.: o novo limite de login do RadFrota)
-- é contornável — o teste que você não conseguia fazer da sua máquina,
-- que tem um IP só.
--
-- Tabela de uma linha só (Id = 1). A senha fica CIFRADA (ASP.NET Data
-- Protection, o mesmo esquema da credencial de laboratório), nunca em
-- texto puro. Idempotente: pode rodar mais de uma vez.
-- ============================================================

IF OBJECT_ID('dbo.ProxySaidaConfig', 'U') IS NULL
BEGIN
    CREATE TABLE ProxySaidaConfig (
        Id            INT           NOT NULL PRIMARY KEY DEFAULT (1),
        Habilitado    BIT           NOT NULL DEFAULT (0),
        Url           NVARCHAR(512) NULL,   -- ex.: http://gateway.provedor.com:8000
        Usuario       NVARCHAR(256) NULL,
        SenhaCifrada  NVARCHAR(2048) NULL,  -- texto protegido, nunca a senha em claro
        AlteradoEm    DATETIME2     NULL,
        AlteradoPorId INT           NULL REFERENCES Usuario(Id),
        CONSTRAINT CK_ProxySaidaConfig_LinhaUnica CHECK (Id = 1)
    );
END
GO

IF NOT EXISTS (SELECT 1 FROM ProxySaidaConfig WHERE Id = 1)
    INSERT INTO ProxySaidaConfig (Id, Habilitado) VALUES (1, 0);
GO

PRINT 'ProxySaidaConfig pronta.';
GO
