using System.Net;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class FalhaTransienteTests
{
    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, true)]
    [InlineData(HttpStatusCode.BadGateway, true)]
    [InlineData(HttpStatusCode.ServiceUnavailable, true)]
    [InlineData(HttpStatusCode.RequestTimeout, true)]
    [InlineData(HttpStatusCode.TooManyRequests, true)]
    [InlineData(HttpStatusCode.NotFound, false)]
    [InlineData(HttpStatusCode.Unauthorized, false)]
    [InlineData(HttpStatusCode.BadRequest, false)]
    [InlineData(HttpStatusCode.OK, false)]
    public void ClassificaStatusHttpPorMereceRetry(HttpStatusCode aStatus, bool aEsperado) =>
        Assert.Equal(aEsperado, FalhaTransiente.MereceRetry(aStatus));

    [Theory]
    [InlineData(typeof(HttpRequestException), true)]
    [InlineData(typeof(TaskCanceledException), true)]
    [InlineData(typeof(IOException), true)]
    [InlineData(typeof(InvalidOperationException), false)]
    [InlineData(typeof(ArgumentException), false)]
    public void ClassificaExcecaoPorMereceRetry(Type aTipo, bool aEsperado)
    {
        var ex = (Exception)Activator.CreateInstance(aTipo)!;
        Assert.Equal(aEsperado, FalhaTransiente.MereceRetry(ex));
    }

    [Fact]
    public void AtrasoCresceExponencialmenteComJitterLimitado()
    {
        var a1 = FalhaTransiente.Atraso(1);
        var a2 = FalhaTransiente.Atraso(2);
        var a3 = FalhaTransiente.Atraso(3);

        // Base sem jitter: 500, 1000, 2000ms — o jitter (0-250ms) nunca derruba a ordem.
        Assert.InRange(a1.TotalMilliseconds, 500, 750);
        Assert.InRange(a2.TotalMilliseconds, 1000, 1250);
        Assert.InRange(a3.TotalMilliseconds, 2000, 2250);
    }
}
