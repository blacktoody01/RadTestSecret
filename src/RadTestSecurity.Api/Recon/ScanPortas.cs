using System.Net.Sockets;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Recon;

public static class ScanPortas
{
    /// <summary>Abre TCP e fecha. Devolve as portas abertas, com concorrência limitada.</summary>
    public static async Task<List<int>> AbertasAsync(
        string aHost, IEnumerable<int> aPortas, int aConcorrencia, TimeSpan aTimeout, CancellationToken aCt)
    {
        var abertas = new List<int>();
        var trava = new SemaphoreSlim(aConcorrencia);
        var tarefas = aPortas.Distinct().Select(async porta =>
        {
            await trava.WaitAsync(aCt);
            try
            {
                using var cliente = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(aCt);
                cts.CancelAfter(aTimeout);
                await cliente.ConnectAsync(aHost, porta, cts.Token);
                lock (abertas) abertas.Add(porta);
            }
            catch { /* fechada ou filtrada */ }
            finally { trava.Release(); }
        });
        await Task.WhenAll(tarefas);
        return abertas.OrderBy(p => p).ToList();
    }

    public static IEnumerable<int> ListaDe(string aProfundidade) =>
        aProfundidade == ProfundidadeRecon.Amplo
            ? Enumerable.Range(1, 1024).Concat(PortasConhecidas.Comuns).Concat([15672, 25565, 50000])
            : PortasConhecidas.Comuns;
}
