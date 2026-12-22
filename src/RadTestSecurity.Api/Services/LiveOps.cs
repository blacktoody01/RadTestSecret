using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>Job em execução nesta instância: o que roda, em qual alvo, em qual worker.</summary>
public sealed record JobVivo(long JobId, TipoJob Tipo, int? AlvoId, string? AlvoNome, string? Host,
                             string? Ambiente, string Worker, DateTime IniciadoEmUtc);

/// <summary>Uma linha do terminal ao vivo.</summary>
public sealed record EventoVivo(long Seq, DateTime EmUtc, long? JobId, string? Tipo, string? Alvo,
                                string Nivel, string Texto);

/// <summary>
/// Live Ops: o job corrente viaja num AsyncLocal desde o JobWorkerBase, então tudo que o worker
/// fizer — log ou requisição HTTP — é atribuído ao job/alvo certo sem mexer em cada módulo.
/// </summary>
public static class LiveOpsContexto
{
    private static readonly AsyncLocal<JobVivo?> _atual = new();
    public static JobVivo? Atual { get => _atual.Value; set => _atual.Value = value; }
}

/// <summary>
/// Barramento em memória do painel Live Ops. Guarda as últimas linhas num anel com número de
/// sequência (o front pede "desde N") e contadores de tráfego por segundo. É por instância:
/// o snapshot de jobs/fila vem do banco, então várias instâncias continuam aparecendo.
/// </summary>
public sealed class LiveOpsBus
{
    public const int Capacidade = 1500;
    private const int LinhasHttpPorSegundoPorJob = 15;

    private readonly EventoVivo?[] _anel = new EventoVivo?[Capacidade];
    private long _seq;
    private readonly object _trava = new();
    private readonly ConcurrentDictionary<long, JobVivo> _ativos = new();
    private readonly ConcurrentDictionary<long, (long Segundo, int Qtd)> _cotaHttp = new();

    // Tráfego: 60 baldes de 1s (2xx/3xx vs 4xx/5xx/falha) + requisições por host nos últimos 5 min.
    private readonly long[] _seg = new long[60];
    private readonly int[] _ok = new int[60];
    private readonly int[] _erro = new int[60];
    private readonly ConcurrentDictionary<string, ConcurrentQueue<long>> _porHost = new();

    public DateTime IniciadoEmUtc { get; } = DateTime.UtcNow;
    public Func<DateTime> Relogio { get; set; } = () => DateTime.UtcNow;

    public long UltimoSeq => Interlocked.Read(ref _seq);
    public IReadOnlyCollection<JobVivo> Ativos => _ativos.Values.ToList();

    public EventoVivo Publicar(string aNivel, string aTexto, JobVivo? aJob = null)
    {
        aJob ??= LiveOpsContexto.Atual;
        var texto = SecretMasker.Mascarar(aTexto);
        if (texto.Length > 400) texto = texto[..400] + "…";
        lock (_trava)
        {
            var seq = ++_seq;
            var ev = new EventoVivo(seq, Relogio(), aJob?.JobId, aJob?.Tipo.ToString(),
                                    aJob?.Host ?? aJob?.AlvoNome, aNivel, texto);
            _anel[seq % Capacidade] = ev;
            return ev;
        }
    }

    /// <summary>Linhas com Seq &gt; aDesde (no máximo aMax, as mais recentes). aDesde=0 devolve o fim do anel.</summary>
    public List<EventoVivo> Desde(long aDesde, int aMax = 300)
    {
        lock (_trava)
        {
            var inicio = Math.Max(aDesde, _seq - Math.Min(aMax, Capacidade));
            var lista = new List<EventoVivo>();
            for (var s = inicio + 1; s <= _seq; s++)
                if (_anel[s % Capacidade] is { } ev && ev.Seq == s) lista.Add(ev);
            return lista;
        }
    }

    /// <summary>Esvazia o terminal. O Seq não volta a zero: o front pede "desde N" e perderia as linhas novas.</summary>
    public void Limpar()
    {
        lock (_trava) Array.Clear(_anel);
    }

    public void JobIniciado(JobVivo aJob)
    {
        _ativos[aJob.JobId] = aJob;
        Publicar("cmd", $"rad {aJob.Tipo.ToString().ToLowerInvariant()} --alvo {aJob.Host ?? aJob.AlvoNome ?? "-"} --job {aJob.JobId}", aJob);
        Publicar("info", $"{aJob.Worker} → {aJob.AlvoNome ?? "-"}{(aJob.Ambiente is null ? "" : $" [{aJob.Ambiente}]")} · job #{aJob.JobId} {aJob.Tipo}", aJob);
    }

    public void JobFinalizado(JobVivo aJob, string aStatus, string? aErro = null)
    {
        _ativos.TryRemove(aJob.JobId, out _);
        _cotaHttp.TryRemove(aJob.JobId, out _);
        var dur = Relogio() - aJob.IniciadoEmUtc;
        var nivel = aStatus switch { "Concluido" => "ok", "Erro" or "Falhou" => "erro", _ => "warn" };
        Publicar(nivel, $"job #{aJob.JobId} {aStatus} em {dur:hh\\:mm\\:ss}{(aErro is null ? "" : $" · {aErro}")}", aJob);
    }

    /// <summary>Uma requisição de saída terminou. Conta sempre; vira linha só dentro da cota por job.</summary>
    public void Http(string aMetodo, Uri? aUri, int? aStatus, double aMs)
    {
        var agora = Relogio();
        var segundo = new DateTimeOffset(agora).ToUnixTimeSeconds();
        var i = (int)(segundo % 60);
        lock (_seg)
        {
            if (_seg[i] != segundo) { _seg[i] = segundo; _ok[i] = 0; _erro[i] = 0; }
            if (aStatus is >= 200 and < 400) _ok[i]++; else _erro[i]++;
        }
        if (aUri is not null)
        {
            var fila = _porHost.GetOrAdd(aUri.Host, _ => new ConcurrentQueue<long>());
            fila.Enqueue(segundo);
            while (fila.TryPeek(out var s) && s < segundo - 300) fila.TryDequeue(out _);
        }

        var job = LiveOpsContexto.Atual;
        if (job is null) return;
        var cota = _cotaHttp.AddOrUpdate(job.JobId, (segundo, 1),
            (_, c) => c.Segundo == segundo ? (segundo, c.Qtd + 1) : (segundo, 1));
        if (cota.Qtd > LinhasHttpPorSegundoPorJob) return;

        var nivel = aStatus switch { null => "erro", >= 500 => "erro", >= 400 => "warn", _ => "http" };
        Publicar(nivel, $"{DescreverRequisicao(aMetodo, aUri, job.Host)} → {(aStatus?.ToString() ?? "falha")} {aMs:0}ms", job);
    }

    /// <summary>
    /// Texto curto da requisição. Para o alvo do job basta o caminho; para outro host, o host vem junto.
    /// Chamadas à API do ZAP (sendRequest) mostram a requisição que o ZAP dispara no alvo, não a URL codificada.
    /// </summary>
    public static string DescreverRequisicao(string aMetodo, Uri? aUri, string? aHostJob)
    {
        if (aUri is null) return $"{aMetodo} ?";
        if (aUri.AbsolutePath.StartsWith("/JSON/", StringComparison.OrdinalIgnoreCase))
        {
            var partes = aUri.AbsolutePath.Trim('/').Split('/');   // JSON/<componente>/<action|view>/<nome>
            var pedido = System.Web.HttpUtility.ParseQueryString(aUri.Query)["request"];
            var linha = pedido?.Split('\n')[0].Trim();
            if (!string.IsNullOrEmpty(linha)) return $"[zap] {Encurtar(linha.Replace(" HTTP/1.1", "").Replace(" HTTP/1.0", ""))}";
            return $"[zap] {string.Join(' ', partes.Skip(1))}";
        }
        var caminho = Encurtar(aUri.PathAndQuery);
        return string.Equals(aUri.Host, aHostJob, StringComparison.OrdinalIgnoreCase)
            ? $"{aMetodo} {caminho}"
            : $"{aMetodo} {aUri.Authority}{caminho}";
    }

    private static string Encurtar(string aTexto) => aTexto.Length > 140 ? aTexto[..140] + "…" : aTexto;

    /// <summary>Requisições por segundo, do mais antigo ao mais novo (60 pontos).</summary>
    public List<(int Ok, int Erro)> Trafego()
    {
        var agora = new DateTimeOffset(Relogio()).ToUnixTimeSeconds();
        var lista = new List<(int, int)>(60);
        lock (_seg)
            for (var s = agora - 59; s <= agora; s++)
            {
                var i = (int)(s % 60);
                lista.Add(_seg[i] == s ? (_ok[i], _erro[i]) : (0, 0));
            }
        return lista;
    }

    public List<(string Host, int Qtd)> TopHosts(int aMax = 5)
    {
        var corte = new DateTimeOffset(Relogio()).ToUnixTimeSeconds() - 300;
        return _porHost
            .Select(kv => (kv.Key, kv.Value.Count(s => s >= corte)))
            .Where(x => x.Item2 > 0)
            .OrderByDescending(x => x.Item2).Take(aMax).ToList();
    }
}

/// <summary>Leva ao terminal os logs dos módulos do RadTest emitidos dentro de um job.</summary>
public sealed class LiveOpsLoggerProvider(LiveOpsBus aBus) : ILoggerProvider
{
    public ILogger CreateLogger(string aCategoria) => new Logger(aBus, aCategoria);
    public void Dispose() { }

    private sealed class Logger(LiveOpsBus aBus, string aCategoria) : ILogger
    {
        private readonly bool _nosso = aCategoria.StartsWith("RadTestSecurity", StringComparison.Ordinal);
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel aNivel) => _nosso && aNivel >= LogLevel.Information && LiveOpsContexto.Atual is not null;

        public void Log<TState>(LogLevel aNivel, EventId aId, TState aEstado, Exception? aEx,
                                Func<TState, Exception?, string> aFormatar)
        {
            if (!IsEnabled(aNivel)) return;
            var texto = aFormatar(aEstado, aEx);
            var nivel = aNivel >= LogLevel.Error ? "erro"
                      : texto.Contains("achado", StringComparison.OrdinalIgnoreCase) && aNivel >= LogLevel.Warning ? "achado"
                      : aNivel == LogLevel.Warning ? "warn" : "info";
            aBus.Publicar(nivel, texto);
        }
    }
}

/// <summary>
/// Escuta o DiagnosticListener do HttpClient ("HttpHandlerDiagnosticListener"): pega toda requisição
/// de saída do processo — qualquer módulo, com ou sem fábrica — sem plugar handler em cada um.
/// </summary>
public sealed class LiveOpsHttpObserver(LiveOpsBus aBus) : IObserver<DiagnosticListener>, IDisposable
{
    private readonly List<IDisposable> _assinaturas = [];
    private IDisposable? _todos;

    public void Iniciar() => _todos = DiagnosticListener.AllListeners.Subscribe(this);

    public void OnNext(DiagnosticListener aListener)
    {
        if (aListener.Name != "HttpHandlerDiagnosticListener") return;
        lock (_assinaturas) _assinaturas.Add(aListener.Subscribe(new Ouvinte(aBus), Habilitado));
    }

    private static bool Habilitado(string aNome, object? a1, object? a2) =>
        aNome is "System.Net.Http.HttpRequestOut" or "System.Net.Http.HttpRequestOut.Stop";

    public void OnCompleted() { }
    public void OnError(Exception error) { }

    public void Dispose()
    {
        _todos?.Dispose();
        lock (_assinaturas) _assinaturas.ForEach(a => a.Dispose());
    }

    private sealed class Ouvinte(LiveOpsBus aBus) : IObserver<KeyValuePair<string, object?>>
    {
        private static readonly ConcurrentDictionary<(Type, string), PropertyInfo?> _props = new();

        private static T? Ler<T>(object aObj, string aNome) where T : class =>
            _props.GetOrAdd((aObj.GetType(), aNome), k => k.Item1.GetProperty(k.Item2))?.GetValue(aObj) as T;

        public void OnNext(KeyValuePair<string, object?> aEv)
        {
            if (aEv.Key != "System.Net.Http.HttpRequestOut.Stop" || aEv.Value is null) return;
            try
            {
                var req = Ler<HttpRequestMessage>(aEv.Value, "Request");
                var resp = Ler<HttpResponseMessage>(aEv.Value, "Response");
                var ativ = Activity.Current;
                var ms = ativ is null ? 0 : (DateTime.UtcNow - ativ.StartTimeUtc).TotalMilliseconds;
                aBus.Http(req?.Method.Method ?? "?", req?.RequestUri, resp is null ? null : (int)resp.StatusCode, ms);
            }
            catch { /* observabilidade nunca derruba a requisição */ }
        }

        public void OnCompleted() { }
        public void OnError(Exception error) { }
    }
}
