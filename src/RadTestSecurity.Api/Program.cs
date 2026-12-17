using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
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
            }
        };
    });

builder.Services.AddAuthorization(opts =>
{
    opts.AddPolicy("Admin",    p => p.RequireClaim("papel", "Admin"));
    opts.AddPolicy("Analista", p => p.RequireClaim("papel", "Admin", "Analista"));
});

// Rate limit do login: 10 tentativas por minuto por IP (contra força bruta)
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
});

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
// Chaves ficam no perfil do usuário do Windows (%LOCALAPPDATA%\ASP.NET\DataProtection-Keys), protegidas por DPAPI.
builder.Services.AddDataProtection().SetApplicationName("RadTestSecurity");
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
builder.Services.AddSingleton<ReconWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ReconWorker>());
builder.Services.AddScoped<IExploracaoRepository, ExploracaoRepository>();
builder.Services.AddScoped<IExploracaoService, ExploracaoService>();
builder.Services.AddSingleton<ExploracaoWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ExploracaoWorker>());
builder.Services.AddScoped<ILaudoService, LaudoService>();
builder.Services.AddScoped<IJobQueueService, JobQueueService>();

// Conectores
builder.Services.AddSingleton<ConectorFactory>();

// Workers (Singleton — gerenciam filas)
builder.Services.AddSingleton<CheckJobWorker>();
builder.Services.AddSingleton<DastJobWorker>();
builder.Services.AddSingleton<CargaJobWorker>();
builder.Services.AddSingleton<ValidacaoJobWorker>();
builder.Services.AddSingleton<SqliLabWorker>();
builder.Services.AddSingleton<ArquivosWorker>();
builder.Services.AddSingleton<VarreduraWorker>();
builder.Services.AddSingleton<ZapOrchestratorService>();

// Registrar workers como IHostedService
builder.Services.AddHostedService(sp => sp.GetRequiredService<CheckJobWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<DastJobWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<CargaJobWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<ValidacaoJobWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<SqliLabWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<ArquivosWorker>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<VarreduraWorker>());

// Recoloca na fila o que ficou parado quando a API reiniciou (filas ficam só na memória)
builder.Services.AddHostedService<RecuperacaoFilasService>();

// ============================================================
// BUILD
// ============================================================
var app = builder.Build();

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

// Remover headers de stack
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.Remove("X-Powered-By");
    ctx.Response.Headers.Remove("Server");
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    await next();
});

if (!app.Environment.IsDevelopment())
    app.UseHttpsRedirection();

app.UseCors("RadFront");
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseMiddleware<AuditMiddleware>();
app.MapControllers();

app.Run();
