using System.Text.Json;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

public class JobQueueTests
{
    [Theory]
    [InlineData(TipoJob.Check)]
    [InlineData(TipoJob.Dast)]
    [InlineData(TipoJob.Carga)]
    [InlineData(TipoJob.Validacao)]
    [InlineData(TipoJob.SqliLab)]
    [InlineData(TipoJob.Arquivos)]
    [InlineData(TipoJob.Varredura)]
    [InlineData(TipoJob.Recon)]
    [InlineData(TipoJob.Exploracao)]
    public void TipoJob_FazRoundTripPeloNomeUsadoNoBanco(TipoJob aTipo)
    {
        // JobRepository grava Tipo.ToString() e lê de volta com Enum.Parse<TipoJob> — se um
        // nome do enum não bater com o CHECK constraint de dbo.Job, o job fica preso na fila.
        var nome = aTipo.ToString();
        Assert.Equal(aTipo, Enum.Parse<TipoJob>(nome));
    }

    [Theory]
    [InlineData(StatusJob.Aguardando)]
    [InlineData(StatusJob.Rodando)]
    [InlineData(StatusJob.Concluido)]
    [InlineData(StatusJob.Erro)]
    [InlineData(StatusJob.Inconclusivo)]
    [InlineData(StatusJob.Cancelado)]
    public void StatusJob_FazRoundTripPeloNomeUsadoNoBanco(StatusJob aStatus)
    {
        var nome = aStatus.ToString();
        Assert.Equal(aStatus, Enum.Parse<StatusJob>(nome));
    }

    [Fact]
    public void DastPayload_SerializaEDeserializaVetoresEModo()
    {
        var original = new DastPayload(["SQLi", "XSS"], "Completo");
        var json = JsonSerializer.Serialize(original);
        var devolta = JsonSerializer.Deserialize<DastPayload>(json);

        Assert.NotNull(devolta);
        Assert.Equal(original.Modo, devolta!.Modo);
        Assert.Equal(original.Vetores, devolta.Vetores);
    }

    [Fact]
    public void JobReserva_CarregaRunIdComoNullableParaJobsSemRunAssociado()
    {
        var reserva = new JobReserva(1, TipoJob.Check, AlvoId: 5, RunId: null, Payload: null, Tentativas: 1);
        Assert.Null(reserva.RunId);
        Assert.Equal(5, reserva.AlvoId);
    }
}
