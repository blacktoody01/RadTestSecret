namespace RadTestSecurity.Api.Services;

/// <summary>
/// Flags dos blocos de fidelidade (A–E). Toda alteração em módulo existente só vale com a
/// flag do módulo ligada; o padrão é desligado, e desligado o módulo roda como antes.
/// A especificação cita a chave <c>Fidelidade:&lt;Modulo&gt;</c> nas regras e
/// <c>Fidelidade:Habilitado:&lt;Modulo&gt;</c> no bloco de configuração: as duas são aceitas.
/// </summary>
public static class Fidelidade
{
    public const string Arquivos = "Arquivos";
    public const string Checks = "Checks";
    public const string Validacao = "Validacao";
    public const string Sqli = "Sqli";
    public const string Dast = "Dast";
    public const string Carga = "Carga";
    /// <summary>Bloco C: política de veredito (só Confirmado reprova).</summary>
    public const string Veredito = "Veredito";
    /// <summary>Bloco D: gravação de achado exige Prova, Controle e Baseline.</summary>
    public const string Achados = "Achados";

    public static bool Ligado(IConfiguration? aConfig, string aModulo)
    {
        if (aConfig is null) return false;
        return string.Equals(aConfig[$"Fidelidade:{aModulo}"], "true", StringComparison.OrdinalIgnoreCase)
            || string.Equals(aConfig[$"Fidelidade:Habilitado:{aModulo}"], "true", StringComparison.OrdinalIgnoreCase);
    }
}
