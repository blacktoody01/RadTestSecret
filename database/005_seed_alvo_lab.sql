USE RAD_RadTestSecurity;
GO

IF NOT EXISTS (SELECT 1 FROM Alvo WHERE CodigoInterno = 'RAD-RTS-DEV')
BEGIN
    DECLARE @ConectorId INT = (SELECT Id FROM Conector WHERE Codigo = 'Generico');
    DECLARE @UsuarioId INT = (SELECT TOP 1 Id FROM Usuario WHERE Email = 'admin@radinfo.com.br');

    INSERT INTO Alvo (Nome, CodigoInterno, UrlBase, Ambiente, Tipo, ConectorId,
        HealthPath, AutorizadoParaCarga, RpsMaximo, Ativo, CriadoPorId)
    VALUES (
        'RAD RadTestSecurity (local)',
        'RAD-RTS-DEV',
        'http://localhost:5189',
        'Dev',
        'ApiEFront',
        @ConectorId,
        '/health',
        1,
        20,
        1,
        @UsuarioId
    );

    DECLARE @AlvoId INT = SCOPE_IDENTITY();

    INSERT INTO AlvoRota (AlvoId, Metodo, Caminho, TipoRota, PermiteCarga, PermiteAtaque, Descricao) VALUES
    (@AlvoId, 'GET',  '/health',         'Publica',     1, 0, 'Health da plataforma'),
    (@AlvoId, 'POST', '/api/auth/login', 'Publica',     0, 1, 'Login JWT'),
    (@AlvoId, 'GET',  '/api/playbooks',  'Autenticada', 1, 1, 'Lista playbooks'),
    (@AlvoId, 'GET',  '/swagger',        'Publica',     0, 1, 'Swagger em Development');

    PRINT 'Alvo lab RAD-RTS-DEV criado.';
END
ELSE
    PRINT 'Alvo lab RAD-RTS-DEV já existe.';
GO
