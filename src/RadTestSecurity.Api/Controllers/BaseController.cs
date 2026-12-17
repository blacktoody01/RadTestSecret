using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace RadTestSecurity.Api.Controllers;

/// <summary>
/// Fase 4: todo controller herda daqui e fica sob o limite geral da API ("api").
/// Um [EnableRateLimiting] de nível de ação (ex.: "login" no AuthController) vence o deste
/// controller — é como o ASP.NET Core resolve metadado por atributo: o mais específico ganha.
/// </summary>
[EnableRateLimiting("api")]
public abstract class BaseController : ControllerBase;
