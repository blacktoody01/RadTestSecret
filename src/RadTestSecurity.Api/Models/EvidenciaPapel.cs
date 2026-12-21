namespace RadTestSecurity.Api.Models;

/// <summary>Bloco D: papel de uma evidência do achado (coluna dbo.Evidencia.Papel, migration 032).</summary>
public static class PapelEvidencia
{
    public const string Prova = "Prova";
    public const string Controle = "Controle";
    public const string Baseline = "Baseline";

    public static readonly string[] Obrigatorios = [Prova, Controle, Baseline];
}

/// <summary>Uma evidência com o papel dela. O conteúdo passa pelo SecretMasker antes de gravar.</summary>
public sealed record EvidenciaPapel(string Papel, string Conteudo);
