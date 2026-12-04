# Mercado ISW — Nueva interfaz minimalista

Mini aplicación web académica realizada en **ASP.NET Core 10, Entity Framework Core y SQL Server**, con interfaz HTML/CSS/JS sin frameworks adicionales.

## Inicio rápido en Windows / Visual Studio 2022

1. Abre Docker Desktop (Linux Containers).
2. En esta carpeta copia `.env.example` a `.env` y establece una contraseña fuerte en `DB_PASSWORD`.
3. Ejecuta `docker compose up --build -d`.
4. Abre **http://localhost:8080**.
5. Comprueba los contenedores: `docker compose ps`. Para errores: `docker compose logs --tail=80 app`.

**No hace falta instalar SQL Server manualmente.** La app crea sus tablas y datos de prueba en el primer arranque.

## Cuentas de demostración

| Rol | Correo | Contraseña |
| --- | --- | --- |
| Administrador | `admin@demo.local` | `Admin123!` |
| Vendedor | `vendedor@demo.local` | `Vendedor123!` |
| Cliente | `cliente@demo.local` | `Cliente123!` |
| Segundo cliente | `cliente2@demo.local` | `Cliente123!` |

Estas credenciales son **solo para laboratorio local**. No publiques la app con ellas.

## Pantallas incluidas

- **Productos:** lista, búsqueda, filtro de existencias/precio, detalle, comentarios y agregar al carrito.
- **Login:** autentica al usuario mediante cookie y muestra las cuentas locales de prueba.
- **Carrito:** agregar, quitar, cambiar cantidades, calcular total y confirmar un pedido sin pagos reales.
- **Pedidos:** ver los pedidos propios, o todos los pedidos para el administrador.
- **Mis productos:** el vendedor solo visualiza y administra sus propios productos; alta, edición y eliminación.
- **Gestión de productos / Administración:** el administrador puede administrar el catálogo completo y ver estadísticas agregadas.

La aplicación no incluye pasarela de pago ni servicio de entregas; no se requieren para este ejercicio.

## Seguridad y alcance académico

- `LAB_MODE=false` es el ajuste predeterminado y recomendado para el uso normal.
- `LAB_MODE=true` **solo** se permite en `Development`, sobre Docker aislado y **nunca** en un servidor público. Activa deliberadamente algunas debilidades de laboratorio (SQLi, XSS almacenado y control de acceso); es responsabilidad del equipo documentar y corregir los hallazgos.
- **Fase 1 pendiente:** completar las cinco PoC exigidas, incluyendo JWT, los diagramas STRIDE/DFD y los CVSS.
- **Fase 2 pendiente:** Redis, Argon2id/bcrypt requerido, TOTP, JWT RS256, refresh tokens, gestión de secretos y SAST/SCA/DAST completo. El CI incluido es una base, no un pipeline de seguridad completo ni validado.
- El formulario de comentarios en modo laboratorio permite contenido sin escape deliberadamente. No introducir datos reales.
- El diseño usa ilustraciones tipográficas locales en vez de imágenes externas, para no depender de recursos o licencias.

## Git

Ejecuta `git init`, `git add .` y `git commit -m "feat: crear mini tienda ISW con tres roles"` si aún no has inicializado el repositorio. Nunca subas `.env`.

## Nota sobre actualizaciones

Si ya ejecutaste una versión anterior, puedes copiar tu `.env` existente a esta carpeta y ejecutar `docker compose up --build -d`. Si conservas la misma configuración de Compose y volumen, se reutilizarán los datos. No uses `docker compose down -v` salvo que quieras borrar la base de datos.

---

## Documento original del proyecto

# Mercado ISW — Proyecto académico UNAPEC

Mini tienda en ASP.NET Core (.NET 10), EF Core, SQL Server y Docker. **No desplegar el modo laboratorio en redes públicas.**

## Ejecución rápida

1. Instalar Docker Desktop (modo Linux containers).
2. `cp .env.example .env` (PowerShell: `Copy-Item .env.example .env`).
3. Editar `.env` con un `DB_PASSWORD` robusto (letras, números y símbolos).
4. `docker compose up --build -d`
5. Abrir http://localhost:8080

Para detener: `docker compose down`. Para reiniciar desde cero borrando datos: `docker compose down -v`.

También se puede abrir `IswStore.csproj` en Visual Studio compatible con .NET 10; en ese caso hay que configurar una conexión SQL Server válida en `ConnectionStrings__Default`.

### Cuentas solo para desarrollo

| Rol | Correo | Contraseña |
| --- | --- | --- |
| Admin | admin@demo.local | Admin123! |
| Vendedor | vendedor@demo.local | Vendedor123! |
| Cliente A | cliente@demo.local | Cliente123! |
| Cliente B | cliente2@demo.local | Cliente123! |

No reutilizar estas cuentas/contraseñas para despliegues reales. Las contraseñas se guardan con bcrypt (cost factor 12, ver Fase 2).

## Fase 1: laboratorio de pentesting (SOLO local)

Cambiar `LAB_MODE=true` en `.env` y reiniciar con `docker compose up -d --build --force-recreate app`. Existe una *simulación aislada de cuatro errores de diseño* para pruebas en el entorno propio:

- **SQL Injection:** concatenación insegura en `GET /api/products?q=...`.
- **XSS almacenado:** comentarios HTML sin escape en el cliente y cookie de sesión legible por JavaScript.
- **IDOR/BOLA:** no se comprueba pertenencia en `/api/cart/{userId}` ni rol en `/api/admin`.
- **Autenticación débil:** sin limitación de intentos y revelación de cuentas existentes.

**JWT débil / `alg: none` (implementado como laboratorio aparte):** la sesión normal de la app sigue usando cookies; el JWT inseguro vive en endpoints separados bajo `/api/lab/jwt-*` (ver `JwtLab.cs`), activos solo con `LAB_MODE=true`, para no mezclar el auth real con el vulnerable.

- `POST /api/lab/jwt-login` con `{ "email": "...", "password": "..." }` devuelve un JWT HS256 firmado con un secreto débil hardcodeado (`isw2026`, ver `JwtLab.cs`).
- `GET /api/lab/jwt-whoami` con header `Authorization: Bearer <token>` devuelve el id/rol/nombre que trae el token, sin volver a consultar la base de datos.
- `GET /api/lab/jwt-admin` con el mismo header: si el rol del token es `Admin`, devuelve datos administrativos. El servidor confía en el campo `alg` que declara el propio token (no fuerza un algoritmo esperado), así que:
  - **Ataque A (alg:none):** decodificar el token, poner `role` en `Admin` en el payload, cambiar el header a `{"alg":"none","typ":"JWT"}`, reconstruir como `header.payload.` (firma vacía) y llamar a `/api/lab/jwt-admin` — el servidor la acepta sin verificar ninguna firma.
  - **Ataque B (secreto débil):** si se descubre el secreto `isw2026` (está en el código fuente), se puede firmar cualquier payload con HMACSHA256 y forjar un token admin válido aunque el bypass `alg:none` se corrija.

Esta es la PoC exigida para Fase 1. La corrección definitiva en Fase 2 (RS256, allow-list de algoritmos, verificación contra la base de datos, expiración de 15 min y refresh token rotativo) debe reemplazar `JwtLab.cs`, no solo parchearlo.

Mantener laboratorio expuesto solo a `127.0.0.1`. No realizar pruebas contra terceros. No usar datos reales.

## Fase 2: Secure Coding + DevSecOps (implementado)

**Secure Coding:**

| Requisito | Implementación |
|---|---|
| Consultas parametrizadas + ORM + whitelist | LINQ de EF Core fuera de `LAB_MODE`; `Valid()`/`Is()` como whitelist |
| CSP, HttpOnly, Secure, SameSite | + `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security` |
| RBAC + ABAC | `Is(user, roles)` por rol + comparación de propietario (`SellerId`/`UserId`) por endpoint |
| Hash de contraseñas | **bcrypt, cost factor 12** (`BCrypt.Net-Next`), reemplaza PBKDF2. **Requiere `docker compose down -v` la primera vez** (ver nota abajo) |
| Rate limiting + bloqueo | Contador Redis (`INCR`+`EXPIRE`), 5 intentos/15 min, con fallback a memoria si Redis no responde; mismo mecanismo protege la verificación 2FA |
| 2FA TOTP | `Otp.NET` (RFC 6238): `GET /api/2fa/setup`, `POST /api/2fa/enable`, `POST /api/2fa/disable`; el login exige el código cuando está habilitado |
| JWT seguro | `JwtSecure.cs`: RS256 (clave privada 2048 bits), algoritmo forzado por el servidor, expiración 15 min, refresh token rotativo (hash SHA-256 en `RefreshTokens`) con detección de reutilización. Endpoints `/api/secure/login`, `/api/secure/refresh`, `/api/secure/logout`, `/api/secure/whoami` |
| Gestión de secretos | Variables de entorno + GitHub Actions Secrets; sin `.env` en el repo. Vault no implementado (desproporcionado para el alcance académico), documentado como mejora futura |

**DevSecOps (`.github/workflows/security.yml`):**

- **SAST:** Semgrep (`p/owasp-top-ten` + `p/csharp` + `p/secrets`), modo `--error`. `JwtLab.cs` excluido a propósito (`.semgrepignore`): es el hallazgo de Fase 1 que la tarea exige demostrar, no un defecto a corregir.
- **SCA:** `dotnet list package --vulnerable --include-transitive`.
- **DAST:** OWASP ZAP Baseline Scan contra el stack real (`docker compose`) levantado en el runner.
- **Docker hardening:** ya existía multi-stage + usuario no-root; se agregó `cap_drop: [ALL]` + `no-new-privileges` en `docker-compose.yml`, y Trivy sigue bloqueando ante `CRITICAL`.

**Pendiente/fuera de alcance:** Vault/KMS dedicado, anti-CSRF explícito (mitigado por `SameSite=Lax` + API JSON), rehash gradual de contraseñas en producción (aquí se usa un corte limpio vía `docker compose down -v`), suite de tests automatizados, migraciones EF formales. Ver `Informe_Blue_Team_Fase2.docx` para el detalle antes/después, la carta de remediación y el mapeo OWASP ASVS L2.

### Migración de contraseñas (bcrypt)

El cambio de PBKDF2 a bcrypt **no es compatible hacia atrás**: un hash PBKDF2 existente no se puede verificar con bcrypt. Para desplegar Fase 2 por primera vez:

```
docker compose down -v
docker compose up --build -d
```

Esto recrea el volumen de SQL Server y reseed-ea las 4 cuentas de prueba con hash bcrypt. Es una migración de credenciales intencional (ver Informe Blue Team), no un defecto.

## Estructura

- `Models.cs`: entidades y DbContext (incluye `RefreshToken` y campos 2FA de Fase 2).
- `Program.cs`: endpoints API, auth y modo local de laboratorio.
- `JwtSecure.cs`: JWT seguro de Fase 2 (RS256 + refresh rotativo), reemplazo corregido de `JwtLab.cs`.
- `wwwroot/`: frontend HTML/CSS/JS responsive.
- `Dockerfile`, `docker-compose.yml`: despliegue local.
- `.github/workflows/security.yml`: pipeline inicial.
- `docs/`: modelado de amenazas, mapa de pruebas y pendientes.

## Diseño de laboratorio

`LAB_MODE` se bloquea fuera de `Development`, y Compose publica solo en localhost. Aun así, no es apropiado usar el modo vulnerable para navegación habitual ni como servicio abierto. La rama de defensa debe conservar el modo inseguro deshabilitado y debe usar pruebas automatizadas para evidenciar las correcciones.

## Nota de verificación

El proyecto fue generado como código fuente. No se ha podido compilar ni ejecutar Docker en el entorno de generación; validar con `docker compose up --build` antes de realizar la entrega académica.

## Imágenes de productos (versión actualizada)

El **administrador** puede crear, modificar y reemplazar imágenes de todos los productos. Un **vendedor** solo puede hacerlo con productos que le pertenecen; el **cliente** no tiene permiso. Esta regla se valida en el servidor, no solo en la interfaz.

- En **Gestionar productos** o **Mis productos**, selecciona **Nuevo producto** o **Editar**.
- El campo **Imagen del producto** permite JPG, PNG o WebP de hasta **2 MB**, muestra vista previa y es opcional.
- Al editar sin elegir un archivo nuevo, la imagen anterior se conserva.
- Si no hay imagen, el catálogo muestra «Sin imagen», en vez de asignar una imagen aleatoria.
- Las imágenes se almacenan como datos binarios en la tabla `Products` (`ImageData` y `ImageContentType`), persistidos en el volumen de SQL Server de Docker. **No hace falta crear ni montar una carpeta uploads.**
- Para actualizar una base existente, el arranque agrega las dos columnas cuando faltan; esto es una adaptación académica simple, no sustituye migraciones formales.

No uses `docker compose down -v` porque elimina los datos de la base. Si utilizas una carpeta nueva con un nombre de proyecto Docker distinto, el volumen anterior puede no reutilizarse automáticamente. Haz una copia de seguridad antes de mover datos existentes.


## Ajustes de interfaz (29 octubre 2026)
- Vista previa de imágenes: la CSP autoriza `blob:` exclusivamente para `img-src`, para mostrar imágenes locales seleccionadas antes del guardado. No se habilita `blob:` para scripts.
- Administración: separación explícita entre tarjetas de resumen, área de acciones y botones; versión adaptable a pantallas pequeñas.
- Sigue siendo un proyecto de laboratorio. No expongas servicios vulnerables a Internet.
