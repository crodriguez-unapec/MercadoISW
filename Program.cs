using IswStore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Collections.Concurrent;
using StackExchange.Redis;
using OtpNet;
using Order = IswStore.Order;

var builder = WebApplication.CreateBuilder(args);
var lab = builder.Configuration.GetValue<bool>("LAB_MODE");
if (lab && !builder.Environment.IsDevelopment()) throw new InvalidOperationException("LAB_MODE solo está permitido en Development.");
var cs = builder.Configuration.GetConnectionString("Default") ?? throw new Exception("Falta ConnectionStrings:Default");
builder.Services.AddDbContext<StoreDb>(o => o.UseSqlServer(cs));
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o => {
 o.Cookie.Name = "isw_session"; o.Cookie.HttpOnly = !lab; o.Cookie.SameSite = SameSiteMode.Lax; o.Cookie.SecurePolicy = lab ? CookieSecurePolicy.None : CookieSecurePolicy.SameAsRequest;
 o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode=401; return Task.CompletedTask; };
 o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode=403; return Task.CompletedTask; };
});
builder.Services.AddAuthorization();
// FASE 2 - Rate limiting distribuido con Redis para fuerza bruta en /api/login (requisito
// "Rate Limiting con Redis"). abortConnect=false evita que el arranque falle si Redis todavía no
// está listo (p.ej. orden de arranque de docker compose); cada llamada se protege además con
// try/catch y cae al contador en memoria (ConcurrentDictionary) si Redis no responde.
var redisConnStr = builder.Configuration["REDIS_CONNECTION"] ?? "redis:6379,abortConnect=false,connectTimeout=3000";
builder.Services.AddSingleton<IConnectionMultiplexer>(ConnectionMultiplexer.Connect(redisConnStr));
var app=builder.Build();
app.Use(async (ctx,next)=>{
 if(!lab) {
  ctx.Response.Headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
  ctx.Response.Headers["X-Content-Type-Options"]="nosniff";
  // FASE 2 - cabeceras adicionales de endurecimiento (defensa en profundidad junto al CSP).
  ctx.Response.Headers["X-Frame-Options"]="DENY";
  ctx.Response.Headers["Referrer-Policy"]="no-referrer";
  ctx.Response.Headers["Permissions-Policy"]="geolocation=(), microphone=(), camera=()";
  // Hallazgo SAST corregido (SCA/SAST - cabecera de transporte ausente, CWE-319): se exige HTTPS
  // en el navegador durante un año e incluye subdominios una vez que la conexión ya llegó por TLS.
  if(ctx.Request.IsHttps) ctx.Response.Headers["Strict-Transport-Security"]="max-age=31536000; includeSubDomains";
 }
 await next();
});
app.UseDefaultFiles(); app.UseStaticFiles(); app.UseAuthentication(); app.UseAuthorization();
// Crea las tablas para simplificar la entrega académica. Para producción usar migraciones.
using(var scope=app.Services.CreateScope()) {
 var db=scope.ServiceProvider.GetRequiredService<StoreDb>();
 var attempts=0;
 while(true) { try { await db.Database.EnsureCreatedAsync(); break; } catch(Exception) when(++attempts<15) { await Task.Delay(2000); } }
 // EnsureCreated no migra esquemas existentes; agregamos columnas/tablas nuevas solo si faltan.
 await db.Database.ExecuteSqlRawAsync(@"IF COL_LENGTH('dbo.Products','ImageData') IS NULL ALTER TABLE dbo.Products ADD ImageData varbinary(max) NULL;");
 await db.Database.ExecuteSqlRawAsync(@"IF COL_LENGTH('dbo.Products','ImageContentType') IS NULL ALTER TABLE dbo.Products ADD ImageContentType nvarchar(30) NULL;");
 await db.Database.ExecuteSqlRawAsync(@"IF COL_LENGTH('dbo.Users','TotpSecret') IS NULL ALTER TABLE dbo.Users ADD TotpSecret nvarchar(64) NULL;");
 await db.Database.ExecuteSqlRawAsync(@"IF COL_LENGTH('dbo.Users','TotpEnabled') IS NULL ALTER TABLE dbo.Users ADD TotpEnabled bit NOT NULL DEFAULT 0;");
 await db.Database.ExecuteSqlRawAsync(@"IF OBJECT_ID('dbo.RefreshTokens') IS NULL
  CREATE TABLE dbo.RefreshTokens(
   Id int IDENTITY(1,1) PRIMARY KEY, UserId int NOT NULL, TokenHash nvarchar(64) NOT NULL,
   CreatedAt datetime2 NOT NULL, ExpiresAt datetime2 NOT NULL, RevokedAt datetime2 NULL, ReplacedByHash nvarchar(64) NULL,
   CONSTRAINT UQ_RefreshTokens_TokenHash UNIQUE(TokenHash));");
 if(!await db.Users.AnyAsync()) {
  db.Users.AddRange(new User {Name="Administrador",Email="admin@demo.local",PasswordHash=Hash("Admin123!"),Role="Admin"},
  new User{Name="Vendedor",Email="vendedor@demo.local",PasswordHash=Hash("Vendedor123!"),Role="Vendedor"},
  new User{Name="Cliente A",Email="cliente@demo.local",PasswordHash=Hash("Cliente123!"),Role="Cliente"},
  new User{Name="Cliente B",Email="cliente2@demo.local",PasswordHash=Hash("Cliente123!"),Role="Cliente"});
  await db.SaveChangesAsync();
  var seller=await db.Users.SingleAsync(x=>x.Role=="Vendedor");
  db.Products.AddRange(new Product{Name="Teclado mecánico",Description="Teclado compacto",Price=2499,Stock=12,SellerId=seller.Id},new Product{Name="Mouse inalámbrico",Description="Mouse ergonómico",Price=899,Stock=18,SellerId=seller.Id},new Product{Name="Monitor 24 pulgadas",Description="Full HD",Price=7999,Stock=8,SellerId=seller.Id});
  await db.SaveChangesAsync();
 }
}
var failures=new ConcurrentDictionary<string,(int Count,DateTime Until)>();
app.MapGet("/api/config",()=> Results.Ok(new { labMode=lab }));
app.MapPost("/api/login",async(LoginRequest req,StoreDb db,HttpContext ctx,IConnectionMultiplexer redis)=>{
 var email=(req.Email??"").Trim().ToLowerInvariant();
 var key=$"{ctx.Connection.RemoteIpAddress}:{email}";
 var redisKey=$"loginfail:{key}";
 if(!lab) {
  // FASE 2: contador de intentos fallidos en Redis (bloqueo tras 5 intentos / 15 min). Si Redis no
  // responde, se degrada automáticamente al contador en memoria que ya existía (failures).
  try {
   var count=await redis.GetDatabase().StringGetAsync(redisKey);
   if(count.HasValue && (long)count>=5) return Results.Problem("Cuenta temporalmente bloqueada.",statusCode:429);
  } catch(RedisConnectionException) {
   if(failures.TryGetValue(key,out var f) && f.Count>=5 && f.Until>DateTime.UtcNow) return Results.Problem("Cuenta temporalmente bloqueada.",statusCode:429);
  }
 }
 var user=await db.Users.SingleOrDefaultAsync(x=>x.Email==email);
 if(user==null || !Verify(req.Password??"",user.PasswordHash)) {
  if(!lab) {
   try {
    var count=await redis.GetDatabase().StringIncrementAsync(redisKey);
    if(count==1) await redis.GetDatabase().KeyExpireAsync(redisKey,TimeSpan.FromMinutes(15));
   } catch(RedisConnectionException) {
    failures.AddOrUpdate(key,_=>(1,DateTime.UtcNow.AddMinutes(15)),(_,f)=>(f.Count+1,DateTime.UtcNow.AddMinutes(15)));
   }
  }
  return Results.Json(new {message=lab && user==null?"Usuario no existe":"Credenciales inválidas"},statusCode:401);
 }
 // FASE 2 - 2FA TOTP: si el usuario lo habilitó, la contraseña sola no basta. Sin código
 // (primer envío del formulario) respondemos requires2fa=true sin iniciar sesión; el frontend
 // debe reenviar el mismo POST agregando totpCode.
 if(user.TotpEnabled) {
  if(string.IsNullOrWhiteSpace(req.TotpCode)) return Results.Ok(new{requires2fa=true});
  // Hallazgo SAST corregido (CWE-307 - sin límite de intentos para un código de 6 dígitos, el
  // 2FA se podía atacar por fuerza bruta): mismo contador Redis que el de contraseña, bajo su
  // propia clave, con el mismo bloqueo de 5 intentos / 15 min.
  var totpKey=$"totpfail:{key}";
  try {
   var totpCount=await redis.GetDatabase().StringGetAsync(totpKey);
   if(totpCount.HasValue && (long)totpCount>=5) return Results.Problem("Demasiados intentos de código 2FA.",statusCode:429);
  } catch(RedisConnectionException) { }
  var totp=new Totp(Base32Encoding.ToBytes(user.TotpSecret));
  if(!totp.VerifyTotp(req.TotpCode,out _,new VerificationWindow(1,1))) {
   try {
    var c=await redis.GetDatabase().StringIncrementAsync(totpKey);
    if(c==1) await redis.GetDatabase().KeyExpireAsync(totpKey,TimeSpan.FromMinutes(15));
   } catch(RedisConnectionException) { }
   return Results.Json(new{message="Código 2FA inválido"},statusCode:401);
  }
  try { await redis.GetDatabase().KeyDeleteAsync(totpKey); } catch(RedisConnectionException) { }
 }
 try { await redis.GetDatabase().KeyDeleteAsync(redisKey); } catch(RedisConnectionException) { }
 failures.TryRemove(key,out _);
 var identity=new ClaimsIdentity(new[]{new Claim(ClaimTypes.NameIdentifier,user.Id.ToString()),new Claim(ClaimTypes.Name,user.Name),new Claim(ClaimTypes.Role,user.Role)},CookieAuthenticationDefaults.AuthenticationScheme);
 await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,new ClaimsPrincipal(identity));
 return Results.Ok(new {user.Id,user.Name,user.Role});
});
app.MapPost("/api/logout",async(HttpContext ctx)=>{await ctx.SignOutAsync();return Results.Ok();}).RequireAuthorization();
app.MapGet("/api/me",(ClaimsPrincipal u)=>Results.Ok(new{id=Uid(u),name=u.Identity!.Name,role=u.FindFirstValue(ClaimTypes.Role)})).RequireAuthorization();
// FASE 2 - 2FA TOTP: enrolamiento. /setup genera y persiste un secreto Base32 nuevo (aún no
// habilitado); /enable confirma con un código válido y activa TotpEnabled; /disable requiere un
// código vigente para desactivar. Documentado en README con los pasos para generar el QR.
app.MapGet("/api/2fa/setup",async(ClaimsPrincipal u,StoreDb db)=>{
 var user=await db.Users.FindAsync(Uid(u));
 if(user==null)return Results.NotFound();
 if(user.TotpEnabled)return Results.BadRequest(new{message="2FA ya está habilitado para esta cuenta."});
 var secret=Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20));
 user.TotpSecret=secret; await db.SaveChangesAsync();
 var otpauth=$"otpauth://totp/MercadoISW:{Uri.EscapeDataString(user.Email)}?secret={secret}&issuer=MercadoISW&digits=6&period=30";
 return Results.Ok(new{secret,otpauthUri=otpauth});
}).RequireAuthorization();
app.MapPost("/api/2fa/enable",async(TotpVerifyRequest req,ClaimsPrincipal u,StoreDb db)=>{
 var user=await db.Users.FindAsync(Uid(u));
 if(user?.TotpSecret==null)return Results.BadRequest(new{message="Primero llama a /api/2fa/setup."});
 var totp=new Totp(Base32Encoding.ToBytes(user.TotpSecret));
 if(!totp.VerifyTotp(req.Code,out _,new VerificationWindow(1,1)))return Results.Json(new{message="Código inválido"},statusCode:401);
 user.TotpEnabled=true; await db.SaveChangesAsync();
 return Results.Ok(new{enabled=true});
}).RequireAuthorization();
app.MapPost("/api/2fa/disable",async(TotpVerifyRequest req,ClaimsPrincipal u,StoreDb db)=>{
 var user=await db.Users.FindAsync(Uid(u));
 if(user?.TotpEnabled!=true || user.TotpSecret==null)return Results.BadRequest();
 var totp=new Totp(Base32Encoding.ToBytes(user.TotpSecret));
 if(!totp.VerifyTotp(req.Code,out _,new VerificationWindow(1,1)))return Results.Json(new{message="Código inválido"},statusCode:401);
 user.TotpEnabled=false; user.TotpSecret=null; await db.SaveChangesAsync();
 return Results.Ok(new{enabled=false});
}).RequireAuthorization();
app.MapGet("/api/products",async(string? q,StoreDb db)=>{
 if(lab && !string.IsNullOrWhiteSpace(q)) {
  // LAB: interpolación SQL insegura intencional. Solo entorno local aislado (LAB_MODE=true,
  // bloqueado fuera de Development — ver arriba). Riesgo aceptado y documentado: es el hallazgo
  // de Fase 1 que la tarea exige demostrar con PoC, por eso se excluye del gate de SAST.
  return Results.Ok((await db.Products.FromSqlRaw($"SELECT * FROM Products WHERE Name LIKE '%{q}%'").ToListAsync()).Select(ProductDto)); // nosemgrep
 }
 return Results.Ok((await db.Products.Where(x=>q==null || x.Name.Contains(q)).OrderBy(x=>x.Id).ToListAsync()).Select(ProductDto));
});
app.MapPost("/api/products",async(ProductInput input,ClaimsPrincipal u,StoreDb db)=>{
 if(!Is(u,"Admin","Vendedor")) return Results.Forbid();
 if(!Valid(input))return Results.BadRequest(new{message="Datos de producto inválidos"});
 var product=new Product{Name=input.Name.Trim(),Description=input.Description.Trim(),Price=input.Price,Stock=input.Stock,SellerId=Uid(u)};
 db.Products.Add(product);await db.SaveChangesAsync();return Results.Ok(ProductDto(product));
}).RequireAuthorization();
app.MapPut("/api/products/{id:int}",async(int id,ProductInput input,ClaimsPrincipal u,StoreDb db)=>{
 var p=await db.Products.FindAsync(id);if(p==null)return Results.NotFound();
 if(!Is(u,"Admin") && !(Is(u,"Vendedor") && p.SellerId==Uid(u)))return Results.Forbid();
 if(!Valid(input))return Results.BadRequest();
 p.Name=input.Name.Trim();p.Description=input.Description.Trim();p.Price=input.Price;p.Stock=input.Stock;await db.SaveChangesAsync();return Results.Ok(ProductDto(p));
}).RequireAuthorization();
// Guardamos la imagen dentro de SQL Server: persiste con el volumen sql_data sin modificar Docker.
app.MapPost("/api/products/{id:int}/image",async(int id,HttpContext ctx,ClaimsPrincipal user,StoreDb db)=>{
 var p=await db.Products.FindAsync(id);
 if(p==null)return Results.NotFound();
 if(!Is(user,"Admin") && !(Is(user,"Vendedor") && p.SellerId==Uid(user)))return Results.Forbid();
 if(!ctx.Request.HasFormContentType)return Results.BadRequest(new {message="Se requiere multipart/form-data."});
 var form=await ctx.Request.ReadFormAsync();
 var file=form.Files.GetFile("image");
 if(file==null)return Results.BadRequest(new {message="Selecciona una imagen."});
 if(file.Length==0 || file.Length>2*1024*1024)return Results.BadRequest(new {message="La imagen debe tener un tamaño máximo de 2 MB."});
 await using var stream=file.OpenReadStream();
 using var mem=new MemoryStream();
 await stream.CopyToAsync(mem);
 var bytes=mem.ToArray();
 string? type=null;
 if(bytes.Length>=8 && bytes.AsSpan(0,8).SequenceEqual(new byte[]{137,80,78,71,13,10,26,10}))type="image/png";
 else if(bytes.Length>=3 && bytes[0]==255 && bytes[1]==216 && bytes[2]==255)type="image/jpeg";
 else if(bytes.Length>=12 && Encoding.ASCII.GetString(bytes,0,4)=="RIFF" && Encoding.ASCII.GetString(bytes,8,4)=="WEBP")type="image/webp";
 if(type==null)return Results.BadRequest(new {message="Solo se permiten imágenes JPG, PNG o WebP válidas."});
 p.ImageData=bytes;p.ImageContentType=type;
 await db.SaveChangesAsync();
 return Results.Ok(new {imageUrl=$"/api/products/{id}/image"});
}).RequireAuthorization();
app.MapGet("/api/products/{id:int}/image",async(int id,StoreDb db)=>{
 var p=await db.Products.FindAsync(id);
 return p?.ImageData is {Length:>0} && p.ImageContentType!=null
  ? Results.File(p.ImageData,p.ImageContentType,enableRangeProcessing:false)
  : Results.NotFound();
});
app.MapDelete("/api/products/{id:int}",async(int id,ClaimsPrincipal u,StoreDb db)=>{
 var p=await db.Products.FindAsync(id);if(p==null)return Results.NotFound();
 if(!Is(u,"Admin") && !(Is(u,"Vendedor") && p.SellerId==Uid(u)))return Results.Forbid();
 if(await db.CartItems.AnyAsync(x=>x.ProductId==id))return Results.BadRequest(new {message="Producto presente en un carrito"});
 db.Products.Remove(p);await db.SaveChangesAsync();return Results.Ok();
}).RequireAuthorization();
app.MapGet("/api/cart/{userId:int}",async(int userId,ClaimsPrincipal u,StoreDb db)=>{
 if(!lab && Uid(u)!=userId && !Is(u,"Admin"))return Results.Forbid();
 return Results.Ok(await db.CartItems.Where(x=>x.UserId==userId).Join(db.Products,c=>c.ProductId,p=>p.Id,(c,p)=>new{c.Id,c.UserId,c.ProductId,c.Quantity,p.Name,p.Price}).ToListAsync());
}).RequireAuthorization();
app.MapPost("/api/cart/{userId:int}",async(int userId,CartInput input,ClaimsPrincipal u,StoreDb db)=>{
 if(!lab && Uid(u)!=userId && !Is(u,"Admin"))return Results.Forbid();
 var p=await db.Products.FindAsync(input.ProductId);if(p==null || input.Quantity<1 || input.Quantity>p.Stock)return Results.BadRequest();
 var existing=await db.CartItems.SingleOrDefaultAsync(x=>x.UserId==userId && x.ProductId==input.ProductId);
 if(existing!=null)existing.Quantity=input.Quantity;else db.CartItems.Add(new CartItem{UserId=userId,ProductId=input.ProductId,Quantity=input.Quantity});
 await db.SaveChangesAsync();return Results.Ok();
}).RequireAuthorization();
app.MapDelete("/api/cart/{userId:int}/{itemId:int}",async(int userId,int itemId,ClaimsPrincipal u,StoreDb db)=>{
 if(!lab && Uid(u)!=userId && !Is(u,"Admin"))return Results.Forbid();
 var item=await db.CartItems.SingleOrDefaultAsync(x=>x.Id==itemId && x.UserId==userId);if(item==null)return Results.NotFound();
 db.CartItems.Remove(item);await db.SaveChangesAsync();return Results.Ok();
}).RequireAuthorization();
app.MapPost("/api/orders",async(ClaimsPrincipal u,StoreDb db)=>{
 var id=Uid(u);var items=await db.CartItems.Where(x=>x.UserId==id).ToListAsync();if(items.Count==0)return Results.BadRequest(new{message="Carrito vacío"});
 var products=await db.Products.Where(x=>items.Select(i=>i.ProductId).Contains(x.Id)).ToDictionaryAsync(x=>x.Id);
 if(items.Any(x=>!products.ContainsKey(x.ProductId)||products[x.ProductId].Stock<x.Quantity))return Results.BadRequest(new{message="Stock insuficiente"});
 decimal total=0;foreach(var item in items){var product=products[item.ProductId];total+=product.Price*item.Quantity;product.Stock-=item.Quantity;}
 db.Orders.Add(new Order{UserId=id,Total=total});db.CartItems.RemoveRange(items);await db.SaveChangesAsync();return Results.Ok(new{total});
}).RequireAuthorization();
app.MapGet("/api/orders",async(ClaimsPrincipal u,StoreDb db)=>{
 var userId=Uid(u);
 var isAdmin=u.IsInRole("Admin");
 return Results.Ok(await db.Orders.Where(x=>x.UserId==userId || isAdmin).OrderByDescending(x=>x.Id).ToListAsync());
}).RequireAuthorization();
app.MapGet("/api/reviews/{productId:int}",async(int productId,StoreDb db)=>Results.Ok(await db.Reviews.Where(x=>x.ProductId==productId).OrderByDescending(x=>x.Id).ToListAsync()));
app.MapPost("/api/reviews",async(ReviewInput input,ClaimsPrincipal u,StoreDb db)=>{
 if(input.Text.Length>2000 || string.IsNullOrWhiteSpace(input.Text) || !await db.Products.AnyAsync(x=>x.Id==input.ProductId))return Results.BadRequest();
 db.Reviews.Add(new Review{ProductId=input.ProductId,UserId=Uid(u),Text=input.Text});await db.SaveChangesAsync();return Results.Ok();
}).RequireAuthorization();
app.MapGet("/api/admin",async(ClaimsPrincipal u,StoreDb db)=>{
 if(!lab && !Is(u,"Admin"))return Results.Forbid();
 return Results.Ok(new{users=await db.Users.CountAsync(),products=await db.Products.CountAsync(),orders=await db.Orders.CountAsync()});
}).RequireAuthorization();
// LAB ONLY: endpoints de la PoC "JWT None Algorithm / secreto débil" (requisito obligatorio Fase 1).
// Implementación deliberadamente insegura (ver JwtLab.cs). Solo existen con LAB_MODE=true.
if(lab) {
 app.MapPost("/api/lab/jwt-login",async(LoginRequest req,StoreDb db)=>{
  var email=(req.Email??"").Trim().ToLowerInvariant();
  var user=await db.Users.SingleOrDefaultAsync(x=>x.Email==email);
  if(user==null || !Verify(req.Password??"",user.PasswordHash))return Results.Json(new{message="Credenciales inválidas"},statusCode:401);
  return Results.Ok(new{token=JwtLab.Create(user.Id,user.Role,user.Name)});
 });
 app.MapGet("/api/lab/jwt-whoami",(HttpContext ctx)=>{
  var token=ctx.Request.Headers.Authorization.ToString().Replace("Bearer ","");
  if(!JwtLab.TryParseInsecure(token,out var id,out var role,out var name))return Results.Json(new{message="Token inválido"},statusCode:401);
  return Results.Ok(new{id,role,name});
 });
 // Endpoint objetivo de la elevación de privilegios: confía ciegamente en el rol que trae el JWT,
 // sin volver a verificarlo contra la base de datos.
 app.MapGet("/api/lab/jwt-admin",async(HttpContext ctx,StoreDb db)=>{
  var token=ctx.Request.Headers.Authorization.ToString().Replace("Bearer ","");
  if(!JwtLab.TryParseInsecure(token,out _,out var role,out _))return Results.Json(new{message="Token inválido"},statusCode:401);
  if(role!="Admin")return Results.Forbid();
  return Results.Ok(new{users=await db.Users.CountAsync(),products=await db.Products.CountAsync(),orders=await db.Orders.CountAsync(),note="Datos administrativos solo accesibles con rol Admin"});
 });
}
// FASE 2 - Secure Coding: reemplazo corregido del laboratorio JWT de Fase 1 (ver JwtSecure.cs).
// Disponible siempre (no depende de LAB_MODE) porque representa el código ya corregido, no la PoC.
app.MapPost("/api/secure/login",async(SecureLoginRequest req,StoreDb db,HttpContext ctx,IConnectionMultiplexer redis)=>{
 var email=(req.Email??"").Trim().ToLowerInvariant();
 var user=await db.Users.SingleOrDefaultAsync(x=>x.Email==email);
 if(user==null || !Verify(req.Password??"",user.PasswordHash))return Results.Json(new{message="Credenciales inválidas"},statusCode:401);
 if(user.TotpEnabled) {
  if(string.IsNullOrWhiteSpace(req.TotpCode))return Results.Ok(new{requires2fa=true});
  var totpKey=$"totpfail:{ctx.Connection.RemoteIpAddress}:{email}";
  try {
   var totpCount=await redis.GetDatabase().StringGetAsync(totpKey);
   if(totpCount.HasValue && (long)totpCount>=5) return Results.Problem("Demasiados intentos de código 2FA.",statusCode:429);
  } catch(RedisConnectionException) { }
  var totp=new Totp(Base32Encoding.ToBytes(user.TotpSecret));
  if(!totp.VerifyTotp(req.TotpCode,out _,new VerificationWindow(1,1))) {
   try {
    var c=await redis.GetDatabase().StringIncrementAsync(totpKey);
    if(c==1) await redis.GetDatabase().KeyExpireAsync(totpKey,TimeSpan.FromMinutes(15));
   } catch(RedisConnectionException) { }
   return Results.Json(new{message="Código 2FA inválido"},statusCode:401);
  }
  try { await redis.GetDatabase().KeyDeleteAsync(totpKey); } catch(RedisConnectionException) { }
 }
 var access=JwtSecure.CreateAccessToken(user.Id,user.Role,user.Name);
 var refreshPlain=JwtSecure.NewOpaqueRefreshToken();
 db.RefreshTokens.Add(new RefreshToken{UserId=user.Id,TokenHash=JwtSecure.HashRefreshToken(refreshPlain),ExpiresAt=DateTime.UtcNow.AddDays(JwtSecure.RefreshTokenDays)});
 await db.SaveChangesAsync();
 return Results.Ok(new{accessToken=access,refreshToken=refreshPlain,expiresIn=900});
});
app.MapPost("/api/secure/refresh",async(RefreshRequest req,StoreDb db)=>{
 var hash=JwtSecure.HashRefreshToken(req.RefreshToken??"");
 var rec=await db.RefreshTokens.SingleOrDefaultAsync(x=>x.TokenHash==hash);
 if(rec==null || rec.ExpiresAt<DateTime.UtcNow)return Results.Json(new{message="Refresh token inválido o expirado"},statusCode:401);
 if(rec.RevokedAt!=null) {
  // Reutilización de un token ya rotado: señal de robo. Se revoca toda la familia del usuario.
  var all=await db.RefreshTokens.Where(x=>x.UserId==rec.UserId && x.RevokedAt==null).ToListAsync();
  foreach(var t in all) t.RevokedAt=DateTime.UtcNow;
  await db.SaveChangesAsync();
  return Results.Json(new{message="Reutilización de refresh token detectada; todas las sesiones fueron revocadas."},statusCode:401);
 }
 var user=await db.Users.FindAsync(rec.UserId);
 if(user==null)return Results.Json(new{message="Refresh token inválido"},statusCode:401);
 var newPlain=JwtSecure.NewOpaqueRefreshToken();
 var newHash=JwtSecure.HashRefreshToken(newPlain);
 rec.RevokedAt=DateTime.UtcNow; rec.ReplacedByHash=newHash;
 db.RefreshTokens.Add(new RefreshToken{UserId=user.Id,TokenHash=newHash,ExpiresAt=DateTime.UtcNow.AddDays(JwtSecure.RefreshTokenDays)});
 await db.SaveChangesAsync();
 return Results.Ok(new{accessToken=JwtSecure.CreateAccessToken(user.Id,user.Role,user.Name),refreshToken=newPlain,expiresIn=900});
});
app.MapPost("/api/secure/logout",async(RefreshRequest req,StoreDb db)=>{
 var hash=JwtSecure.HashRefreshToken(req.RefreshToken??"");
 var rec=await db.RefreshTokens.SingleOrDefaultAsync(x=>x.TokenHash==hash);
 if(rec!=null && rec.RevokedAt==null){rec.RevokedAt=DateTime.UtcNow;await db.SaveChangesAsync();}
 return Results.Ok();
});
app.MapGet("/api/secure/whoami",(HttpContext ctx)=>{
 var token=ctx.Request.Headers.Authorization.ToString().Replace("Bearer ","");
 if(!JwtSecure.TryValidate(token,out var id,out var role,out var name))return Results.Json(new{message="Token inválido"},statusCode:401);
 return Results.Ok(new{id,role,name});
});
app.MapFallbackToFile("index.html");
app.Run();
static object ProductDto(Product x)=>new {x.Id,x.Name,x.Description,x.Price,x.Stock,x.SellerId,imageUrl=x.ImageData is {Length:>0} ? $"/api/products/{x.Id}/image" : (string?)null};
static bool Valid(ProductInput x)=>!string.IsNullOrWhiteSpace(x.Name)&&x.Name.Length<=120&&x.Description.Length<=1000&&x.Price>0&&x.Stock>=0;
static int Uid(ClaimsPrincipal u)=>int.Parse(u.FindFirstValue(ClaimTypes.NameIdentifier)!);
static bool Is(ClaimsPrincipal u,params string[] roles)=>roles.Any(u.IsInRole);
// FASE 2 - Secure Coding: hashing de contraseñas con bcrypt (cost factor 12) en vez de PBKDF2.
// IMPORTANTE: al desplegar este cambio por primera vez hay que recrear el volumen de la base de
// datos (`docker compose down -v`) para que las 4 cuentas semilla se re-creen con hash bcrypt;
// los hashes PBKDF2 anteriores no son compatibles con Verify() y quedarían inutilizables, lo cual
// documentamos como una migración de credenciales intencional (ver Informe Blue Team).
static string Hash(string password)=>BCrypt.Net.BCrypt.HashPassword(password,workFactor:12);
static bool Verify(string password,string stored){ try { return BCrypt.Net.BCrypt.Verify(password,stored); } catch { return false; } }
