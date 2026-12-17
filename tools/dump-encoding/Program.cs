using Microsoft.Data.SqlClient;

var cs = Environment.GetEnvironmentVariable("RADTEST_CONNECTION_STRING") ?? throw new InvalidOperationException("Defina a variável de ambiente RADTEST_CONNECTION_STRING.");
using var conn = new SqlConnection(cs);
conn.Open();

void Dump(string sql)
{
    using var cmd = new SqlCommand(sql, conn);
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        for (int i = 0; i < r.FieldCount; i++)
            Console.Write((i == 0 ? "" : " | ") + r.GetValue(i));
        Console.WriteLine();
    }
}

Console.WriteLine("=== PLAYBOOK ===");
Dump("SELECT Id, Nome, Descricao FROM Playbook");
Console.WriteLine("=== CONTROLES ===");
Dump("SELECT Id, ControleCodigo, Nome, Descricao FROM PlaybookControle ORDER BY Id");
Console.WriteLine("=== CONECTOR ===");
Dump("SELECT Id, Nome, Descricao FROM Conector");
Console.WriteLine("=== CONFIG ===");
Dump("SELECT Chave, Descricao FROM Configuracao");
Console.WriteLine("=== ROTAS ===");
Dump("SELECT Id, Descricao FROM AlvoRota");
