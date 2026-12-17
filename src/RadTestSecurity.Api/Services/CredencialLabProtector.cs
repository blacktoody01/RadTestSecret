using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Criptografa a senha da credencial de laboratório do alvo.
/// Diferente da senha dos usuários do sistema (BCrypt, só verificação), esta senha
/// precisa ser recuperada para o worker fazer login no alvo, por isso usa
/// criptografia reversível (ASP.NET Data Protection).
/// </summary>
public class CredencialLabProtector(IDataProtectionProvider aProvider, ILogger<CredencialLabProtector> aLogger)
{
    private readonly IDataProtector _protector = aProvider.CreateProtector("RadTestSecurity.CredencialLab.v1");

    public string Proteger(string aSenha) => _protector.Protect(aSenha);

    /// <summary>
    /// Devolve a senha em texto puro, ou null se o valor gravado não puder ser lido
    /// (ex.: hash BCrypt de versões antigas, ou chave de criptografia perdida).
    /// </summary>
    public string? Revelar(string? aValorGravado)
    {
        if (string.IsNullOrWhiteSpace(aValorGravado)) return null;

        // Versões antigas gravavam hash BCrypt ($2a$/$2b$/$2y$), que não tem como reverter.
        if (aValorGravado.StartsWith("$2"))
        {
            aLogger.LogWarning(
                "Senha de laboratório do alvo está no formato antigo (hash BCrypt). Cadastre a senha de novo em Alvos.");
            return null;
        }

        try
        {
            return _protector.Unprotect(aValorGravado);
        }
        catch (CryptographicException ex)
        {
            aLogger.LogWarning(ex,
                "Não foi possível descriptografar a senha de laboratório do alvo. Cadastre a senha de novo em Alvos.");
            return null;
        }
    }
}
