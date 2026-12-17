using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace RadTestSecurity.Api.Services;

/// <summary>Fase 11: /health/ready falha se o SQL Server não responde — orquestrador (k8s, etc.)
/// tira a instância de trás do balanceador em vez de mandar requisição pra quem não processa.</summary>
public sealed class SqlHealthCheck(IConfiguration aConfig) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext aContext, CancellationToken aCt = default)
    {
        try
        {
            using var conn = new SqlConnection(aConfig.GetConnectionString("DefaultConnection"));
            await conn.OpenAsync(aCt);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT 1";
            cmd.CommandTimeout = 5;
            await cmd.ExecuteScalarAsync(aCt);
            return HealthCheckResult.Healthy("SQL Server respondeu.");
        }
        catch (Exception ex)
        {
            return HealthCheckResult.Unhealthy("SQL Server não respondeu.", ex);
        }
    }
}
