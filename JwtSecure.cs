using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace IswStore;

// FASE 2 - Secure Coding: reemplazo seguro de JwtLab.cs (Fase 1, "JWT None Algorithm / secreto débil").
// Corrige los dos defectos explotados en la PoC de Fase 1:
//   1) Firma asimétrica RS256 (clave privada 2048 bits) en vez de un secreto simétrico hardcodeado:
//      nadie puede forjar un token válido sin la clave privada del servidor.
//   2) El servidor exige explícitamente el algoritmo esperado (allow-list = { RS256 }) en vez de
//      confiar en el campo "alg" que declara el propio token: un token alg=none o alg=HS256 es
//      rechazado de inmediato por ValidateToken, sin llegar a inspeccionar la firma.
// Además agrega expiración corta (15 min) y refresh tokens rotativos persistidos en BD (ver
// RefreshToken en Models.cs) con detección de reutilización, cumpliendo el requisito de Fase 2:
// "JWT Seguro: RS256 con clave privada, expiración corta (15min) + Refresh Token rotativo en DB".
public static class JwtSecure
{
    public const string Issuer = "isw-store";
    public const string Audience = "isw-store-clients";
    private const int AccessTokenMinutes = 15;
    public const int RefreshTokenDays = 7;

    // Par de claves RSA generado una sola vez por proceso (campo estático). En un despliegue real
    // esta clave privada se cargaría desde un secreto gestionado (variable de entorno / vault /
    // KMS) y se rotaría periódicamente; aquí se genera en memoria para mantener la demo autocontenida.
    // Limitación conocida y documentada: al reiniciar el proceso se invalidan los tokens emitidos
    // previamente, porque la clave cambia.
    private static readonly RSA Key = RSA.Create(2048);
    private static readonly RsaSecurityKey SigningKey = new(Key) { KeyId = "isw-store-rsa-1" };
    private static readonly SigningCredentials Credentials = new(SigningKey, SecurityAlgorithms.RsaSha256);

    public static string CreateAccessToken(int userId, string role, string name)
    {
        var handler = new JwtSecurityTokenHandler();
        var token = new JwtSecurityToken(
            issuer: Issuer,
            audience: Audience,
            claims: new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, userId.ToString()),
                new Claim(ClaimTypes.Role, role),
                new Claim(ClaimTypes.Name, name),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
            },
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(AccessTokenMinutes),
            signingCredentials: Credentials);
        return handler.WriteToken(token);
    }

    // Validación estricta: algoritmo forzado a RS256 (ValidAlgorithms), emisor/audiencia e
    // integridad de firma verificados contra la clave pública. Nunca se lee "alg" del token para
    // decidir cómo validar, al contrario de JwtLab.TryParseInsecure.
    public static bool TryValidate(string? token, out int userId, out string role, out string name)
    {
        userId = 0; role = ""; name = "";
        if (string.IsNullOrWhiteSpace(token)) return false;
        var handler = new JwtSecurityTokenHandler();
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Issuer,
            ValidateAudience = true,
            ValidAudience = Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = SigningKey,
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
        try
        {
            var principal = handler.ValidateToken(token, parameters, out _);
            // JwtSecurityTokenHandler remapea "sub" -> ClaimTypes.NameIdentifier al validar.
            userId = int.Parse(principal.FindFirstValue(ClaimTypes.NameIdentifier)
                               ?? principal.FindFirstValue(JwtRegisteredClaimNames.Sub) ?? "0");
            role = principal.FindFirstValue(ClaimTypes.Role) ?? "";
            name = principal.FindFirstValue(ClaimTypes.Name) ?? "";
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string NewOpaqueRefreshToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string HashRefreshToken(string refreshToken)
    {
        var bytes = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(refreshToken));
        return Convert.ToBase64String(bytes);
    }
}
