using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Validacao;

/// <summary>Um campo que a rota devolveu sem autenticação.</summary>
public record CampoExposto(string Caminho, string Tipo, string Categoria, string Amostra);

/// <summary>
/// O que foi lido, pronto para o relatório do dev. Completo (Dev/Homolog, sistemas nossos em teste): valores reais.
/// Senão: valores sensíveis mascarados.
/// </summary>
public record LeituraAnalisada(string Formato, int Bytes, int? Registros, List<CampoExposto> Campos, string CorpoMascarado, bool Completo = false)
{
    public IEnumerable<CampoExposto> Sensiveis => Campos.Where(c => c.Categoria != LeituraExposta.Dado);
    public bool Tem(string aCategoria) => Campos.Any(c => c.Categoria == aCategoria);
}

/// <summary>
/// Transforma a resposta lida sem JWT em evidência para o dev: quais campos vieram,
/// o tipo de cada um, o que é sensível, e o corpo com os valores sensíveis mascarados.
/// Em Dev/Homolog (aCompleto) grava o dado real e o corpo inteiro: são sistemas nossos em teste, e o dev
/// precisa ver exatamente o que vazou. Fora disso (Cliente, que a Validação já bloqueia) tudo sai mascarado.
/// </summary>
public static class LeituraExposta
{
    public const string Segredo = "Segredo";
    public const string Infra = "Infraestrutura";
    public const string Pessoal = "Dado pessoal";
    public const string Dado = "Dado";

    private const int MaxCampos = 60;
    private const int MaxCorpo = 1800;
    private const int MaxRegistrosNoCorpo = 3;
    private const int MaxCorpoCompleto = 60_000;

    private static readonly Regex _nomeSegredo = new(
        @"senha|password|passwd|pwd|secret|segredo|token|apikey|api_key|accesskey|privatekey|secretkey|" +
        @"connectionstring|stringconexao|stringdeconexao|jwt|bearer|credencial|credential|hash|salt|chaveapi|chavesecreta",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex _nomeInfra = new(
        @"servidor|server|host|datasource|^ip$|ipaddress|enderecoip|porta$|^port$|usuario|^user$|username|userid|^login$|" +
        @"database|^banco|bancos|catalog|instancia|instance|dominio|domain|conexao|connection|^url|endpoint|caminho|diretorio|^path$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex _nomePessoal = new(
        @"cpf|cnpj|^rg$|email|e_mail|telefone|celular|^fone|whatsapp|nascimento|endereco|logradouro|^cep$|" +
        @"nomecompleto|nomemae|^mae$|salario|cartao|^pis$|ctps",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex _valorSegredo = new(
        @"(?i)\b(password|pwd|senha)\s*=|^eyJ[\w-]+\.[\w-]+\.|-----BEGIN [A-Z ]*PRIVATE KEY|^\$2[aby]\$\d\d\$",
        RegexOptions.Compiled);

    private static readonly Regex _valorPessoal = new(
        @"^[\w.+-]+@[\w-]+\.[\w.-]+$|^\d{3}\.?\d{3}\.?\d{3}-?\d{2}$|^\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}$",
        RegexOptions.Compiled);

    private static readonly Regex _valorInfra = new(
        @"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$|(?i)\b(server|data source|initial catalog|database)\s*=",
        RegexOptions.Compiled);

    // Para corpo que não é JSON (HTML, texto, XML): mascara só o que tem forma de segredo.
    private static readonly (Regex Padrao, string Troca)[] _mascarasTexto =
    [
        (new Regex(@"(?i)\b(password|pwd|senha|secret|token|api[_-]?key)(""?\s*[=:]\s*""?)[^""';,\s<&}]+", RegexOptions.Compiled), "$1$2***"),
        (new Regex(@"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*", RegexOptions.Compiled), "eyJ***(JWT)"),
        (new Regex(@"[\w.+-]+@[\w-]+\.[\w.-]+", RegexOptions.Compiled), "***@***"),
        (new Regex(@"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", RegexOptions.Compiled), "***.***.***-**"),
        (new Regex(@"(?i)\b(server|data source|user id|uid)(\s*=\s*)[^;""<]+", RegexOptions.Compiled), "$1$2***"),
    ];

    public static LeituraAnalisada Analisar(string? aCorpo, string? aContentType = null, bool aCompleto = false)
    {
        var corpo = aCorpo ?? "";
        var bytes = Encoding.UTF8.GetByteCount(corpo);
        JsonNode? json = null;
        try { if (corpo.TrimStart() is ['{' or '[', ..]) json = JsonNode.Parse(corpo); }
        catch (JsonException) { }

        if (json == null)
        {
            var formato = (aContentType ?? "").Contains("html", StringComparison.OrdinalIgnoreCase) || corpo.TrimStart().StartsWith('<')
                ? "HTML/XML" : "texto";
            return new LeituraAnalisada(formato, bytes, null, [], Texto(corpo, aCompleto), aCompleto);
        }

        var campos = new Dictionary<string, CampoExposto>();
        int? registros = null;
        JsonNode? exibir;
        if (json is JsonArray lista)
        {
            registros = lista.Count;
            foreach (var item in lista.Take(20)) Percorrer(item, "[]", campos, aCompleto);
            if (aCompleto) exibir = lista;
            else
            {
                var amostra = new JsonArray();
                foreach (var item in lista.Take(MaxRegistrosNoCorpo)) amostra.Add(Mascarar(item?.DeepClone(), null));
                exibir = amostra;
            }
        }
        else
        {
            Percorrer(json, "", campos, aCompleto);
            exibir = aCompleto ? json : Mascarar(json.DeepClone(), null);
        }

        var texto = exibir?.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // acentos legíveis
        }) ?? "";
        if (!aCompleto && registros > MaxRegistrosNoCorpo)
            texto += $"\n… e mais {registros - MaxRegistrosNoCorpo} registro(s) com os mesmos campos";
        var max = aCompleto ? MaxCorpoCompleto : MaxCorpo;
        if (texto.Length > max) texto = texto[..max] + $"\n… (cortado em {max} caracteres; a resposta tinha {bytes} bytes)";

        return new LeituraAnalisada("JSON", bytes, registros, campos.Values.Take(MaxCampos).ToList(), texto, aCompleto);
    }

    /// <summary>Corpo para a evidência: inteiro em Dev/Homolog, mascarado fora disso.</summary>
    public static string Texto(string? aTexto, bool aCompleto)
    {
        if (!aCompleto) return MascararTexto(aTexto, 600);
        if (string.IsNullOrEmpty(aTexto)) return "";
        return aTexto.Length <= MaxCorpoCompleto ? aTexto : aTexto[..MaxCorpoCompleto] + $"… (cortado em {MaxCorpoCompleto} caracteres)";
    }

    /// <summary>Mascara segredos, e-mails, CPFs e dados de conexão num texto livre.</summary>
    public static string MascararTexto(string? aTexto, int aMax)
    {
        if (string.IsNullOrEmpty(aTexto)) return "";
        var t = aTexto;
        foreach (var (padrao, troca) in _mascarasTexto) t = padrao.Replace(t, troca);
        return t.Length <= aMax ? t : t[..aMax] + "… (cortado)";
    }

    /// <summary>Categoria pelo nome do campo e, se o nome não disser nada, pela cara do valor.</summary>
    public static string Classificar(string? aNome, string? aValor)
    {
        var nome = (aNome ?? "").Replace("_", "").Replace("-", "");
        if (nome.Length > 0)
        {
            if (_nomeSegredo.IsMatch(nome)) return Segredo;
            if (_nomePessoal.IsMatch(nome)) return Pessoal;
            if (_nomeInfra.IsMatch(nome)) return Infra;
        }
        if (string.IsNullOrEmpty(aValor)) return Dado;
        if (_valorSegredo.IsMatch(aValor)) return Segredo;
        if (_valorPessoal.IsMatch(aValor)) return Pessoal;
        if (_valorInfra.IsMatch(aValor)) return Infra;
        return Dado;
    }

    /// <summary>Segredo nunca aparece. Infra e dado pessoal: 3 primeiros caracteres e o tamanho.</summary>
    public static string Ocultar(string aValor, string aCategoria, bool aCompleto = false)
    {
        if (aCompleto) return aValor.Length == 0 ? "(vazio)" : aValor.Length <= 120 ? aValor : aValor[..120] + "…";
        if (aValor.Length == 0) return "(vazio)";
        if (aCategoria == Segredo) return $"*** ({aValor.Length} caracteres)";
        if (aCategoria == Dado) return aValor.Length <= 60 ? aValor : aValor[..60] + "…";
        return aValor.Length <= 4 ? $"*** ({aValor.Length} caracteres)" : $"{aValor[..3]}*** ({aValor.Length} caracteres)";
    }

    private static void Percorrer(JsonNode? aNo, string aCaminho, Dictionary<string, CampoExposto> aCampos, bool aCompleto)
    {
        if (aCampos.Count >= MaxCampos || aNo is not JsonObject obj) return;
        foreach (var (nome, valor) in obj)
        {
            var caminho = aCaminho.Length == 0 ? nome : $"{aCaminho}.{nome}";
            if (aCampos.ContainsKey(caminho)) { if (valor is JsonObject or JsonArray) Descer(valor, caminho, aCampos, aCompleto); continue; }

            switch (valor)
            {
                case JsonObject:
                    aCampos[caminho] = new(caminho, "objeto", Dado, "{…}");
                    Percorrer(valor, caminho, aCampos, aCompleto);
                    break;
                case JsonArray arr:
                    var primitivos = arr.Where(x => x is JsonValue).Select(x => x!.ToString()).ToList();
                    var catLista = primitivos.Count > 0
                        ? Pior(primitivos.Select(p => Classificar(nome, p)).Append(Classificar(nome, null)))
                        : Classificar(nome, null);
                    var amostra = primitivos.Count > 0
                        ? string.Join(", ", primitivos.Take(5).Select(p => Ocultar(p, catLista, aCompleto))) + (primitivos.Count > 5 ? ", …" : "")
                        : arr.Count > 0 ? "[{…}]" : "[]";
                    aCampos[caminho] = new(caminho, $"lista ({arr.Count} itens)", catLista, amostra);
                    Descer(arr, caminho, aCampos, aCompleto);
                    break;
                case JsonValue v:
                    var (tipo, texto) = Valor(v);
                    // booleano/nulo não carrega o segredo ("temSenha": true é só um indicador)
                    var cat = tipo is "texto" or "número" ? Classificar(nome, texto) : Dado;
                    aCampos[caminho] = new(caminho, tipo, cat, tipo is "texto" or "número" ? Ocultar(texto, cat, aCompleto) : texto);
                    break;
                default:
                    aCampos[caminho] = new(caminho, "nulo", Dado, "null");
                    break;
            }
        }
    }

    private static void Descer(JsonNode? aNo, string aCaminho, Dictionary<string, CampoExposto> aCampos, bool aCompleto)
    {
        if (aNo is JsonObject) Percorrer(aNo, aCaminho, aCampos, aCompleto);
        else if (aNo is JsonArray arr) foreach (var x in arr.Take(5)) if (x is JsonObject) Percorrer(x, aCaminho + "[]", aCampos, aCompleto);
    }

    private static JsonNode? Mascarar(JsonNode? aNo, string? aNome)
    {
        switch (aNo)
        {
            case JsonObject obj:
                foreach (var nome in obj.Select(p => p.Key).ToList())
                    obj[nome] = Mascarar(obj[nome], nome);
                return obj;
            case JsonArray arr:
                for (var i = 0; i < arr.Count; i++) arr[i] = Mascarar(arr[i]?.DeepClone(), aNome);
                return arr;
            case JsonValue v:
                var (tipo, texto) = Valor(v);
                if (tipo is not ("texto" or "número")) return v;
                var cat = Classificar(aNome, texto);
                return cat == Dado ? (tipo == "texto" && texto.Length > 60 ? JsonValue.Create(texto[..60] + "…") : v) : JsonValue.Create(Ocultar(texto, cat));
            default:
                return aNo;
        }
    }

    private static (string Tipo, string Texto) Valor(JsonValue aValor) =>
        aValor.GetValueKind() switch
        {
            JsonValueKind.String => ("texto", aValor.GetValue<string>()),
            JsonValueKind.Number => ("número", aValor.ToJsonString()),
            JsonValueKind.True or JsonValueKind.False => ("booleano", aValor.ToJsonString()),
            _ => ("nulo", "null"),
        };

    private static string Pior(IEnumerable<string> aCategorias)
    {
        var lista = aCategorias.ToList();
        foreach (var c in new[] { Segredo, Pessoal, Infra })
            if (lista.Contains(c)) return c;
        return Dado;
    }

    /// <summary>Bloco de texto que vai para a coluna Evidencia: o dev entende sem abrir mais nada.</summary>
    public static string MontarEvidencia(string aMetodo, string aUrl, int aStatus, string? aContentType, LeituraAnalisada aLeitura)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Requisição: {aMetodo} {aUrl}");
        sb.AppendLine("           sem header Authorization (nenhum token, nenhum cookie de sessão)");
        sb.AppendLine($"Resposta:   HTTP {aStatus} · {(string.IsNullOrWhiteSpace(aContentType) ? aLeitura.Formato : aContentType)} · {aLeitura.Bytes} bytes" +
                      (aLeitura.Registros is { } n ? $" · {n} registro(s)" : ""));
        sb.AppendLine();

        if (aLeitura.Campos.Count > 0)
        {
            sb.AppendLine($"Campos lidos ({aLeitura.Campos.Count}):");
            var largura = Math.Min(aLeitura.Campos.Max(c => c.Caminho.Length), 32);
            foreach (var c in aLeitura.Campos)
            {
                var marca = c.Categoria == Dado ? "" : $"  [{c.Categoria.ToUpperInvariant()}]";
                sb.AppendLine($"  - {c.Caminho.PadRight(largura)}  {c.Tipo,-16} {c.Amostra}{marca}");
            }
            sb.AppendLine();
        }

        sb.AppendLine(aLeitura.Completo
            ? "Corpo lido (resposta real, completa):"
            : "Corpo lido (valores sensíveis mascarados pelo RadTestSecurity):");
        sb.AppendLine(aLeitura.CorpoMascarado);
        sb.AppendLine();
        sb.AppendLine("Reproduzir (deve voltar 401 depois da correção):");
        sb.Append($"  curl -i -X {aMetodo} \"{aUrl}\"");
        return sb.ToString();
    }

    public static string MontarDetalhe(string aMetodo, string aCaminho, int aStatus, LeituraAnalisada aLeitura)
    {
        var sb = new StringBuilder($"Sem JWT, {aMetodo} {aCaminho} respondeu HTTP {aStatus}");
        if (aLeitura.Registros is { } n) sb.Append($" com {n} registro(s)");
        if (aLeitura.Campos.Count > 0) sb.Append($" e {aLeitura.Campos.Count(c => !c.Caminho.Contains('.'))} campo(s)");
        sb.Append('.');
        foreach (var grupo in aLeitura.Sensiveis.GroupBy(c => c.Categoria))
            sb.Append($" {grupo.Key}: {string.Join(", ", grupo.Select(c => c.Caminho).Take(8))}{(grupo.Count() > 8 ? ", …" : "")}.");
        if (!aLeitura.Sensiveis.Any() && aLeitura.Campos.Count > 0)
            sb.Append($" Campos: {string.Join(", ", aLeitura.Campos.Where(c => !c.Caminho.Contains('.')).Select(c => c.Caminho).Take(10))}.");
        return sb.ToString();
    }

    public static string MontarRecomendacao(LeituraAnalisada aLeitura)
    {
        var sb = new StringBuilder("Coloque [Authorize] nesta rota (ou no controller) e valide o JWT antes de consultar o banco: sem token a resposta deve ser 401.");
        if (aLeitura.Tem(Segredo))
            sb.Append(" A resposta traz segredo (senha/token/chave): tire esses campos do DTO e troque os valores, pois já ficaram expostos.");
        if (aLeitura.Tem(Infra))
            sb.Append(" A resposta revela infraestrutura (servidor, usuário, nomes de banco): isso não deve ir para o cliente nem com login. Devolva só o que a tela usa, ou restrinja a rota a administradores.");
        if (aLeitura.Tem(Pessoal))
            sb.Append(" Há dado pessoal (CPF, e-mail, telefone…): exposição sem login é incidente de LGPD; avalie quem pode ter acessado.");
        return sb.ToString();
    }
}
