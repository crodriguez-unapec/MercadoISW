# Checklist del docente

## Segundo parcial

- [x] Mini-app con Cliente, Vendedor y Administrador
- [x] Inicio de sesión, CRUD productos, carrito y pedidos
- [x] Gitignore, Dockerfile y docker-compose
- [x] Borrador DFD, STRIDE y 8+ amenazas
- [ ] SQLi Blind + evidencia de exfiltración documentada
- [ ] XSS almacenado + demostración documentada en laboratorio de cookies
- [ ] IDOR/BOLA + evidencia Burp
- [ ] Fuerza bruta + enumeración + evidencia Burp
- [ ] JWT inseguro + demostración de elevación a Admin
- [ ] Cálculos CVSS v3.1, informe y video

## Final

- [x] Corregir y verificar 5 hallazgos — código escrito (SQLi/IDOR ya corregidos desde diseño de Fase 1; XSS confirmado en wwwroot/app.js; Auth + JWT con código nuevo). **Falta:** `docker compose up --build` para confirmar que compila y corre.
- [x] bcrypt (cost 12) + Redis + 2FA — código escrito, **falta build/verificación local**
- [x] JWT RS256 15min + refresh rotativo en DB — `JwtSecure.cs`, **falta build/verificación local**
- [x] HTTPS + CSP y cookies completas — HSTS/X-Frame-Options/Referrer-Policy/Permissions-Policy agregados. Anti-CSRF explícito NO implementado (mitigado por SameSite=Lax + API JSON; documentado como aceptado en el informe)
- [ ] Vault / secretos — NO implementado (se usa env vars + GitHub Secrets; Vault queda como mejora futura documentada)
- [x] Semgrep en CI (p/owasp-top-ten + p/csharp + p/secrets, modo --error) — **falta correrlo una vez en GitHub Actions para confirmar que pasa en verde y documentar los 2 High**
- [x] SCA dependencias — `dotnet list package --vulnerable` agregado al pipeline
- [x] ZAP baseline en Docker automatizado — agregado al pipeline, **falta confirmar que corre verde en GitHub Actions**
- [x] Trivy sobre imagen construida sin CRITICAL — ya existía, se mantiene
- [x] Diffs antes/después + carta gerencia + OWASP ASVS L2 — `Informe_Blue_Team_Fase2.docx`
- [ ] Demostración en vivo: ataques dejan de funcionar y CI falla al reintroducirlos — pendiente, responsabilidad del equipo en la defensa
