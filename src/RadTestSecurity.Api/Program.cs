using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.Tokens;
using RadTestSecurity.Api.Connectors;
using RadTestSecurity.Api.Middleware;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;

var builder = WebApplication.CreateBuilder(args);

// ============================================================
// CONFIGURAÇÃO
// ============================================================
builder.Configuration
    .AddJsonFile("appsettings.json", optional: false)
    .AddJsonFile($"appsettings.{builder.Environment.EnvironmentName}.json", optional: true)
    .AddJsonFile("appsettings.Database.json", optional: true)  // ← não commitar
    .AddEnvironmentVariables();

// ============================================================
// SERVICES
// ============================================================
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new Microsoft.OpenApi.Models.OpenApiInfo
    {
        Title = "RAD RadTestSecurity API",
        Version = "v1",
        Description = "Plataforma de segurança defensiva e DAST para o time RADINFO"
    });
    c.AddSecurityDefinition("Bearer", new Microsoft.OpenApi.Models.OpenApiSecurityScheme
    {
        Name = "Authorization",
        Description = "JWT Bearer token. Formato: Bearer {token}",
        In = Microsoft.OpenApi.Models.ParameterLocation.Header,
        Type = Microsoft.OpenApi.Models.SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT"
    });
    c.AddSecurityRequirement(new Microsoft.OpenApi.Models.OpenApiSecurityRequirement
    {
        {
            new Microsoft.OpenApi.Models.OpenApiSecurityScheme
            {
                Reference = new Microsoft.OpenApi.Models.OpenApiReference
                {
                    Type = Microsoft.OpenApi.Models.ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });
});

// JWT — a chave NUNCA fica no appsettings.json versionado.
// Fica no appsettings.Database.json (local) ou na variável de ambiente JwtSettings__SecretKey.
var jwt = builder.Configuration.GetSection("JwtSettings");
var chaveJwt = jwt["SecretKey"];
if (string.IsNullOrWhiteSpace(chaveJwt) || Encoding.UTF8.GetByteCount(chaveJwt) < 32)
    throw new InvalidOperationException(
        "JwtSettings:SecretKey ausente ou curta (mínimo 32 bytes). Defina em appsettings.Database.json " +
        "({ \"JwtSettings\": { \"SecretKey\": \"...\" } }) ou na variável de ambiente JwtSettings__SecretKey. " +
        "Gere uma no PowerShell: $b = New-Object byte[] 64; " +
        "[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)");
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateLifetime         = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer              = jwt["Issuer"],
            ValidAudience            = jwt["Audience"],
            RoleClaimType            = "papel",
            NameClaimType            = "nome",
            IssuerSigningKey         = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(chaveJwt))
        };
        options.Events = new JwtBearerEvents
        {
            OnChallenge = ctx =>
            {
                ctx.HandleResponse();
                ctx.Response.StatusCode = 401;
                ctx.Response.ContentType = "application/json";
                return ctx.Response.WriteAsync("{\"erro\":\"Não autorizado. Token ausente ou inválido.\"}");
            },
            // Fase 4: revogação de JWT. O token carrega a TokenVersion de quando foi emitido;
            // se o usuário trocou a senha ou pediu "sair de todos" depois, a versão no banco
            // mudou e o token antigo para de valer mesmo sem ter expirado. Cache de 30s para
            // não bater no banco a cada requisição autenticada.
            OnTokenValidated = async ctx =>
            {
                var tvClaim = ctx.Principal?.FindFirst("tv")?.Value;
                var subClaim = ctx.Principal?.FindFirst("sub")?.Value;
                if (tvClaim is null || subClaim is null || !int.TryParse(subClaim, out var usuarioId))
                {
                    ctx.Fail("Token sem claims obrigatórias.");
                    return;
                }

                var cache = ctx.HttpContext.RequestServices.GetRequiredService<IMemoryCache>();
                var chaveCache = $"tv:{usuarioId}";
                if (!cache.TryGetValue(chaveCache, out int tvAtual))
                {
                    var repo = ctx.HttpContext.RequestServices.GetRequiredService<IUsuarioRepository>();
                    var tv = await repo.ObterTokenVersionAsync(usuarioId);
                    if (tv is null) { ctx.Fail("Usuário não existe mais."); return; }
                    tvAtual = tv.Value;
                    cache.Set(chaveCache, tvAtual, TimeSpan.FromSeconds(30));
                }

                if (!int.TryParse(tvClaim, out var tvToken) || tvToken != tvAtual)
                    ctx.Fail("Token revogado (senha trocada ou sessões encerradas).");
            }
        };
    });

builder.Services.AddAuthorization(opts =>
{
    opts.AddPolicy("Admin",    p => p.RequireClaim("papel", "Admin"));
    opts.AddPolicy("Analista", p => p.RequireClaim("papel", "Admin", "Analista"));
});

// Rate limit do login: 10 tentativas por minuto por IP (contra força bruta)
// + um limite geral por IP para toda a API (fase 4), janela deslizante contra rajada.
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "desconhecido",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = builder.Configuration.GetValue("Login:TentativasPorMinuto", 10),
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        }));
    o.AddPolicy("api", ctx => RateLimitPartition.GetSlidingWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "desconhecido",
        _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = builder.Configuration.GetValue("Api:RequisicoesPorMinuto", 300),
            Window = TimeSpan.FromMinutes(1),
            SegmentsPerWindow = 4,
            QueueLimit = 0,
        }));
});

builder.Services.AddMemoryCache();

// Fase 11: /health/live não checa nada (só prova que o processo está de pé); /health/ready
// checa o SQL (sem banco, nenhuma etapa funciona mesmo).
builder.Services.AddHealthChecks().AddCheck<SqlHealthCheck>("sql", tags: ["ready"]);

// CORS (front local em dev)
builder.Services.AddCors(options =>
    options.AddPolicy("RadFront", policy =>
        policy.WithOrigins(
            "http://localhost:5173",
            "http://localhost:5174",
            "http://localhost:3000",
            builder.Configuration["FrontUrl"] ?? "http://localhost:5173")
        .AllowAnyHeader()
        .AllowAnyMethod()
        .AllowCredentials()));

// Data Protection (senha da credencial de laboratório dos alvos).
// Fase 5: chaves persistidas em dbo.ChaveProtecaoDados em vez de %LOCALAPPDATA% — com DPAPI
// por máquina, uma segunda instância (ou um container recriado) não conseguiria decifrar o que
// a outra cifrou. Em Production exige certificado pra proteger a chave em repouso no banco;
// falha a subida se não tiver, em vez de guardar chave em claro no banco silenciosamente.
var connStringDataProtection = builder.Configuration.GetConnectionString("DefaultConnection")!;
var dpBuilder = builder.Services.AddDataProtection()
    .SetApplicationName("RadTestSecurity")
    .AddKeyManagementOptions(o => o.XmlRepository = new DataProtectionSqlStore(connStringDataProtection));

var thumbprintCertDataProtection = builder.Configuration["DataProtection:CertificadoThumbprint"];
if (!string.IsNullOrWhiteSpace(thumbprintCertDataProtection))
{
    using var store = new System.Security.Cryptography.X509Certificates.X509Store(
        System.Security.Cryptography.X509Certificates.StoreName.My,
        System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser);
    store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
    var cert = store.Certificates.Find(
        System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint,
        thumbprintCertDataProtection, validOnly: false).OfType<System.Security.Cryptography.X509Certificates.X509Certificate2>().FirstOrDefault()
        ?? throw new InvalidOperationException($"Certificado {thumbprintCertDataProtection} (DataProtection:CertificadoThumbprint) não encontrado no repositório Cert:\\CurrentUser\\My.");
    dpBuilder.ProtectKeysWithCertificate(cert);
}
else if (!builder.Environment.IsDevelopment())
{
    throw new InvalidOperationException(
        "DataProtection:CertificadoThumbprint ausente. Fora de Development as chaves do Data Protection " +
        "(que protegem a credencial de laboratório dos alvos) não podem ficar em claro em dbo.ChaveProtecaoDados. " +
        "Configure um certificado em Cert:\\CurrentUser\\My e aponte o thumbprint, ou rode como Development.");
}
builder.Services.AddSingleton<CredencialLabProtector>();

// Repositórios
builder.Services.AddScoped<IUsuarioRepository, UsuarioRepository>();
builder.Services.AddScoped<IAlvoRepository, AlvoRepository>();
builder.Services.AddScoped<IRunRepository, RunRepository>();
builder.Services.AddScoped<IAuditRepository, AuditRepository>();
builder.Services.AddScoped<IPlaybookRepository, PlaybookRepository>();
builder.Services.AddScoped<IConfiguracaoRepository, ConfiguracaoRepository>();
builder.Services.AddScoped<IArquivosRepository, ArquivosRepository>();
builder.Services.AddScoped<IVarreduraRepository, VarreduraRepository>();
builder.Services.AddScoped<IAchadoRepository, AchadoRepository>();

// Services
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<RotaDiscoveryService>();
builder.Services.AddScoped<IAlvoService, AlvoService>();
builder.Services.AddScoped<ICheckService, CheckService>();
builder.Services.AddScoped<IDastService, DastService>();
builder.Services.AddScoped<ICargaService, CargaService>();
builder.Services.AddScoped<IValidacaoService, ValidacaoService>();
builder.Services.AddScoped<IProvaNavegadorService, ProvaNavegadorService>();
builder.Services.AddScoped<ISqliLabService, SqliLabService>();
builder.Services.AddScoped<IArquivosService, ArquivosService>();
builder.Services.AddScoped<IVarreduraService, VarreduraService>();
builder.Services.AddScoped<IAchadoService, AchadoService>();
builder.Services.AddScoped<IReconRepository, ReconRepository>();
builder.Services.AddScoped<IReconService, ReconService>();
builder.Services.AddScoped<IExploracaoRepository, ExploracaoRepository>();
builder.Services.AddScoped<IExploracaoService, ExploracaoService>();
builder.Services.AddScoped<ILaudoService, LaudoService>();
builder.Services.AddScoped<IJobQueueService, JobQueueService>();

// Conectores
builder.Services.AddSingleton<ConectorFactory>();

// Fase 3: fábrica HTTP única (SSRF, teto de bytes, retry) — ainda não plugada nos módulos (ver commit).
builder.Services.Configure<HttpEgressOptions>(builder.Configuration.GetSection("HttpEgress"));
builder.Services.AddSingleton<RadHttp>();

// Fidelidade, bloco A: baseline de resposta (soft-404) por alvo. Só é consultado com Fidelidade:<Modulo> ligado.
builder.Services.AddSingleton<BaselineResposta>();
builder.Services.AddScoped<IRunBaselineRepository, RunBaselineRepository>();
// Fidelidade, bloco B: login por perfil para a matriz de autenticação (ContextoExecucao).
builder.Services.AddScoped<ILoginAlvoPerfis, LoginAlvoPerfis>();

// Fase 9: nível de agressividade — adapta o PerfilVarredura já existente pra forma de gate.
builder.Services.AddSingleton<IAgressividadeGate, AgressividadeGate>();

// Fase 1: fila persistida em dbo.Job (substitui as filas em memória de cada worker).
builder.Services.AddScoped<IJobQueue, JobRepository>();
builder.Services.AddSingleton<CancelamentoRegistry>();
builder.Services.AddScoped<IExecucaoRepository, ExecucaoRepository>();
builder.Services.AddScoped<ICancelamentoService, CancelamentoService>();
builder.Services.AddScoped<IResetTestesService, ResetTestesService>();
builder.Services.AddSingleton<ZapOrchestratorService>();

// Workers: cada um reserva só o próprio Tipo em dbo.Job (ver JobWorkerBase).
builder.Services.AddHostedService<CheckJobWorker>();
builder.Services.AddHostedService<DastJobWorker>();
builder.Services.AddHostedService<CargaJobWorker>();
builder.Services.AddHostedService<ValidacaoJobWorker>();
builder.Services.AddHostedService<SqliLabWorker>();
builder.Services.AddHostedService<ArquivosWorker>();
builder.Services.AddHostedService<VarreduraWorker>();
builder.Services.AddHostedService<ReconWorker>();
builder.Services.AddHostedService<ExploracaoWorker>();

// Marca como Erro execuções órfãs da subida e, a cada 60s, devolve à fila jobs com lease vencido
// (a instância que os reservou caiu no meio do processamento).
builder.Services.AddHostedService<RecuperacaoFilasService>();

// Live Ops: terminal ao vivo do que cada job executa em cada alvo (logs + requisições HTTP de saída).
// O DiagnosticListener do HttpClient cria uma Activity por requisição; o propagador "sem saída"
// garante que isso não injete traceparent/baggage nas requisições enviadas aos alvos.
System.Diagnostics.DistributedContextPropagator.Current =
    System.Diagnostics.DistributedContextPropagator.CreateNoOutputPropagator();
builder.Services.AddSingleton<LiveOpsBus>();
builder.Services.AddSingleton<LiveOpsHttpObserver>();
builder.Services.AddSingleton<ILoggerProvider, LiveOpsLoggerProvider>();

// ============================================================
// BUILD
// ============================================================
var app = builder.Build();

// Antes dos workers subirem (app.Run), para nenhuma requisição de job escapar do terminal.
app.Services.GetRequiredService<LiveOpsHttpObserver>().Iniciar();

// Carrega o proxy residencial de saída (se configurado no banco) para o estado global.
// Falha ao ler não impede a API de subir: o modo proxy simplesmente fica desligado.
using (var scope = app.Services.CreateScope())
{
    try
    {
        var configRepo = scope.ServiceProvider.GetRequiredService<IConfiguracaoRepository>();
        var protector  = scope.ServiceProvider.GetRequiredService<CredencialLabProtector>();
        var proxy = await configRepo.ObterProxyAsync();
        if (proxy != null)
            ProxySaida.Definir(proxy.Habilitado, proxy.Url, proxy.Usuario, protector.Revelar(proxy.SenhaCifrada));
    }
    catch (Exception ex)
    {
        app.Logger.LogWarning(ex, "Não foi possível carregar o proxy de saída no startup; modo proxy fica desligado.");
    }
}

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

// Correlação: todo pedido ganha um X-Correlation-Id (usa o que vier do cliente, senão gera um
// novo), devolvido na resposta e disponível pros logs/handler de erro amarrarem tudo da mesma
// requisição — essencial pra investigar um erro relatado pelo usuário sem reproduzir na hora.
app.Use(async (ctx, next) =>
{
    var correlacao = ctx.Request.Headers.TryGetValue("X-Correlation-Id", out var existente) && !string.IsNullOrWhiteSpace(existente)
        ? existente.ToString()
        : Guid.NewGuid().ToString("n");
    ctx.Items["CorrelationId"] = correlacao;
    ctx.Response.Headers["X-Correlation-Id"] = correlacao;
    using (app.Logger.BeginScope(new Dictionary<string, object> { ["CorrelationId"] = correlacao }))
        await next();
});

// Exception handler global: nunca vaza stack trace/detalhe interno pro cliente; devolve
// ProblemDetails com o CorrelationId pra achar o erro de verdade no log do servidor.
app.UseExceptionHandler(builder2 => builder2.Run(async ctx =>
{
    var feature = ctx.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>();
    var correlacao = ctx.Items["CorrelationId"]?.ToString();
    if (feature?.Error is { } ex)
        app.Logger.LogError(ex, "Erro não tratado em {Path}. CorrelationId={CorrelationId}", feature.Path, correlacao);

    ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
    ctx.Response.ContentType = "application/problem+json";
    await ctx.Response.WriteAsJsonAsync(new
    {
        type = "about:blank",
        title = "Erro interno.",
        status = 500,
        correlationId = correlacao
    });
}));

// Headers de segurança — a API não serve HTML próprio, mas Swagger/erros podem renderizar algo
// no navegador, então CSP restritiva por padrão mesmo assim.
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.Remove("X-Powered-By");
    ctx.Response.Headers.Remove("Server");
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    ctx.Response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    ctx.Response.Headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
    if (!app.Environment.IsDevelopment())
        ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    await next();
});

if (!app.Environment.IsDevelopment())
    app.UseHttpsRedirection();

app.UseCors("RadFront");
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseMiddleware<AuditMiddleware>();
app.MapHealthChecks("/health/live", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = _ => false });
app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    Predicate = c => c.Tags.Contains("ready")
});

app.MapControllers();

app.Run();
