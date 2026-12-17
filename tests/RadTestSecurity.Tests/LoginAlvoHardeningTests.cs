using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

/// <summary>Fase 4: lockout progressivo de login e emissão do claim "tv" (revogação de JWT).</summary>
public class LoginAlvoHardeningTests
{
    private sealed class FakeUsuarioRepository : IUsuarioRepository
    {
        public Usuario? Usuario;
        public int ChamadasFalha, ChamadasOk, ChamadasIncrementoTv;
        public DateTime? UltimoBloqueadoAte;

        public Task<Usuario?> BuscarPorEmailAsync(string aEmail) => Task.FromResult(Usuario);
        public Task<Usuario?> BuscarPorIdAsync(int aId) => Task.FromResult(Usuario);
        public Task<int> CriarAsync(Usuario aUsuario) => Task.FromResult(1);

        public Task RegistrarLoginFalhoAsync(int aUsuarioId, DateTime? aBloqueadoAte)
        {
            ChamadasFalha++;
            UltimoBloqueadoAte = aBloqueadoAte;
            if (Usuario != null) { Usuario.TentativasFalhas++; Usuario.BloqueadoAte = aBloqueadoAte; }
            return Task.CompletedTask;
        }

        public Task RegistrarLoginOkAsync(int aUsuarioId)
        {
            ChamadasOk++;
            if (Usuario != null) { Usuario.TentativasFalhas = 0; Usuario.BloqueadoAte = null; }
            return Task.CompletedTask;
        }

        public Task<int> IncrementarTokenVersionAsync(int aUsuarioId)
        {
            ChamadasIncrementoTv++;
            if (Usuario != null) Usuario.TokenVersion++;
            return Task.FromResult(Usuario?.TokenVersion ?? 0);
        }

        public Task<int?> ObterTokenVersionAsync(int aUsuarioId) => Task.FromResult((int?)Usuario?.TokenVersion);
    }

    private static IConfiguration ConfigDeTeste() => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["JwtSettings:SecretKey"] = "chave-de-teste-com-pelo-menos-32-bytes-de-tamanho",
            ["JwtSettings:Issuer"] = "RadTestSecurity",
            ["JwtSettings:Audience"] = "RadTestSecurityFront",
            ["JwtSettings:ExpiracaoMinutos"] = "60",
        }).Build();

    private static Usuario UsuarioValido() => new()
    {
        Id = 1, Nome = "Teste", Email = "teste@rad.local", Papel = "Admin",
        SenhaHash = BCrypt.Net.BCrypt.HashPassword("senha-correta-123"),
    };

    private static AuthService CriarService(FakeUsuarioRepository aRepo) =>
        new(aRepo, ConfigDeTeste(), new HostingEnvironmentFake("Production"), NullLogger<AuthService>.Instance);

    private sealed class HostingEnvironmentFake(string aNome) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = aNome;
        public string ApplicationName { get; set; } = "Testes";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    [Fact]
    public async Task FalhaDeSenhaNaoBloqueiaAntesDaQuintaTentativa()
    {
        var repo = new FakeUsuarioRepository { Usuario = UsuarioValido() };
        var service = CriarService(repo);

        for (var i = 0; i < 4; i++)
            await service.LoginAsync("teste@rad.local", "senha-errada");

        Assert.Equal(4, repo.ChamadasFalha);
        Assert.Null(repo.UltimoBloqueadoAte);
    }

    [Fact]
    public async Task QuintaFalhaBloqueiaPorUmMinuto()
    {
        var repo = new FakeUsuarioRepository { Usuario = UsuarioValido() };
        var service = CriarService(repo);

        for (var i = 0; i < 5; i++)
            await service.LoginAsync("teste@rad.local", "senha-errada");

        Assert.NotNull(repo.UltimoBloqueadoAte);
        var minutos = (repo.UltimoBloqueadoAte!.Value - DateTime.UtcNow).TotalMinutes;
        Assert.InRange(minutos, 0.5, 1.5);
    }

    [Fact]
    public async Task DecimaFalhaBloqueiaPorCincoMinutos()
    {
        // Preset em 9 falhas: um bloqueio de 1min ativo impediria a 6ª~10ª tentativa de contar
        // de verdade (ver ContaBloqueadaRecusaLoginMesmoComSenhaCorreta) — a escalada real
        // acontece ao longo de várias janelas, não em 10 tentativas na mesma janela de 1 min.
        var usuario = UsuarioValido();
        usuario.TentativasFalhas = 9;
        var repo = new FakeUsuarioRepository { Usuario = usuario };
        var service = CriarService(repo);

        await service.LoginAsync("teste@rad.local", "senha-errada");

        var minutos = (repo.UltimoBloqueadoAte!.Value - DateTime.UtcNow).TotalMinutes;
        Assert.InRange(minutos, 4.5, 5.5);
    }

    [Fact]
    public async Task ContaBloqueadaRecusaLoginMesmoComSenhaCorreta()
    {
        var usuario = UsuarioValido();
        usuario.BloqueadoAte = DateTime.UtcNow.AddMinutes(1);
        var repo = new FakeUsuarioRepository { Usuario = usuario };
        var service = CriarService(repo);

        var (sucesso, token, _, erro) = await service.LoginAsync("teste@rad.local", "senha-correta-123");

        Assert.False(sucesso);
        Assert.Null(token);
        Assert.Contains("bloqueada", erro);
        Assert.Equal(0, repo.ChamadasFalha); // não conta mais uma tentativa enquanto já está bloqueado
    }

    [Fact]
    public async Task LoginComSucessoZeraContadorDeFalhas()
    {
        var usuario = UsuarioValido();
        usuario.TentativasFalhas = 3;
        var repo = new FakeUsuarioRepository { Usuario = usuario };
        var service = CriarService(repo);

        var (sucesso, token, _, _) = await service.LoginAsync("teste@rad.local", "senha-correta-123");

        Assert.True(sucesso);
        Assert.NotNull(token);
        Assert.Equal(1, repo.ChamadasOk);
    }

    [Fact]
    public async Task TokenCarregaClaimTvComATokenVersionAtual()
    {
        var usuario = UsuarioValido();
        usuario.TokenVersion = 7;
        var repo = new FakeUsuarioRepository { Usuario = usuario };
        var service = CriarService(repo);

        var (_, token, _, _) = await service.LoginAsync("teste@rad.local", "senha-correta-123");

        var jwt = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(token);
        Assert.Equal("7", jwt.Claims.First(c => c.Type == "tv").Value);
    }
}
