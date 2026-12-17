using System.Xml.Linq;
using Dapper;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Data.SqlClient;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Guarda as chaves do Data Protection em dbo.ChaveProtecaoDados em vez de
/// %LOCALAPPDATA% — qualquer instância/container lendo o mesmo banco consegue
/// decifrar a credencial de laboratório cifrada por outra (fase 5).
/// </summary>
public sealed class DataProtectionSqlStore(string aConnectionString) : IXmlRepository
{
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        using var conn = new SqlConnection(aConnectionString);
        var linhas = conn.Query<string>("SELECT Xml FROM dbo.ChaveProtecaoDados");
        return linhas.Select(XElement.Parse).ToList();
    }

    public void StoreElement(XElement aElemento, string aFriendlyName)
    {
        using var conn = new SqlConnection(aConnectionString);
        conn.Execute(
            "INSERT INTO dbo.ChaveProtecaoDados (Id, Xml) VALUES (@Id, @Xml)",
            new { Id = Guid.NewGuid(), Xml = aElemento.ToString(SaveOptions.DisableFormatting) });
    }
}
