namespace RadTestSecurity.Api.Services;
public sealed record ControleArquivo(string Requisicao, string Resposta, string Motivo);
/// <summary>Monta o par de controle do módulo Arquivos: a mesma sonda contra um caminho inexistente. Sem esse par, um 200 do alvo não prova que o arquivo existe.
public sealed class ControleNegativoArquivos
{
    public ControleArquivo Montar(string aCaminhoSonda, int aStatusBaseline, string aHashBaseline, string? aTipoBaseline) =>
        new(Requisicao: $"GET {aCaminhoSonda}",
            Resposta: $"status={aStatusBaseline} hash={aHashBaseline} content-type={aTipoBaseline ?? "-"}",
            Motivo: "caminho inexistente do run");
}
