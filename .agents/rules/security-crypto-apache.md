---
trigger: model_decision
description: Reglas obligatorias de seguridad criptográfica, Protocolo v1, aislamiento Multi-Tenant, IETF Web Bot Auth, privacidad jurídica y configuración Apache/LiteSpeed .htaccess.
---

# Reglas de Dominio: Seguridad, Protocolo v1 y Apache/LiteSpeed

## 1. Protocolo v1 y Criptografía (`libsodium` + PASETO v4)
- Todos los mensajes de protocolo llevan versión explícita (`"v": 1`) y los tokens soportan rotación mediante `kid`.
- **`/kg/challenge` (`POST`):**
  - 100% **sin estado** (cero escrituras en SQLite).
  - Firmado con **MAC con clave** (`sodium_crypto_generichash($payload, $tenantChallengeKey)`). Prohibido usar hashes sin clave como firma.
- **`/kg/verify` (`POST`):**
  - Orden estricto de validación: **1)** cuerpo `≤ 16 KB` y JSON válido → **2)** `siteId` existente y `Origin` autorizado → **3)** MAC con clave + TTL (`\Time\Duration`) → **4)** PoW → **5)** `INSERT` atómico en `spent_challenges` → **6)** extracción y puntuación.
  - **Prohibido actuar como oráculo:** nunca devolver `deny`, `honeypot`, `riskScore` ni `reasons` al navegador. Devolver siempre `{ status: "ready", token: "v4.local...", exp }` (veredicto cifrado dentro) o `{ status: "step_up", ticket, mode }` con *jitter* sobre una fracción de la zona gris.
  - Consumir el `cid` en el **primer intento** de `/kg/verify`; si hay *step-up*, emitir un nuevo `cid` encadenado.
- **Tokens estándar PASETO v4:**
  - `v4.local` (`XChaCha20-Poly1305` + `BLAKE2b`) para verificación vía `/kg/siteverify`.
  - `v4.public` (`Ed25519`) + endpoint `/kg/public-key` en formato **JWKS** (`kid`) para verificación local opcional.
  - Vincular siempre `site_id`, `origin_hash`, `action` y `form_hash` (mitigación de *token relay*).
- **Gestión de claves:**
  - Clave maestra generada con `random_bytes(32)`, almacenada **fuera de `public_html`** (`chmod 0600`), jamás en la BD.
  - Derivar claves independientes por tenant con `sodium_crypto_kdf_derive_from_key()`.
- **`/kg/health`:** protegido siempre por **llave admin obligatoria** (`Authorization: Bearer <admin_key>`); nunca exponer versiones internas sin autenticación.

## 2. Multi-Tenant, CGNAT, Web Bot Auth y Privacidad
- **CORS dinámico (`CorsGuard`):** validar `Origin` con `Uri\WhatWg\Url` contra `SiteConfig::$allowedOrigins`; devolver `Access-Control-Allow-Origin: <origin_exacto>` y `Vary: Origin` (nunca `*` en endpoints dinámicos); responder `OPTIONS` con `Access-Control-Max-Age: 600`.
- **Rate-limiting compatible con CGNAT:** cubetas multigranulares (IPv4 `/32`+`/24`; IPv6 `/64`+`/56`+`/48`) con prefijo **seudonimizado** (`BLAKE2b(prefijo || sal_diaria)`). Solo eleva dificultad PoW (`clamp()`); **nunca bloquea duro por `/24`**.
- **Defensa colectiva entre dominios:** estrictamente **`opt-in` por tenant** (respeto de corresponsabilidad RGPD entre clientes distintos).
- **IETF Web Bot Auth:** verificar *HTTP Message Signatures* contra claves públicas permitidas por el administrador y aplicar la política por acción (`allow`, `require_human`, `deny`).
- **Precisión documental:** hablar siempre de **seudonimización** (no anonimización) de subredes, lista cerrada de sondas necesarias (ePrivacy art. 5.3) y llamar **token de continuidad *first-party*** al token local (no Privacy Pass RFC 9576).

## 3. Checklist obligatorio para `.htaccess` (Apache 2.4 / LiteSpeed)
- `Options -Indexes` habilitado.
- Tipos MIME: `AddType application/wasm .wasm` y `AddType text/javascript .js .mjs` (RFC 9239).
- Incluir las 4 variantes comprimidas: `.wasm.br`, `.wasm.gz`, `.js.br` y **`.js.gz`**.
- Incluir `[E=no-gzip:1]` para impedir doble compresión por `mod_deflate`.
- Emitir `Header append Vary Accept-Encoding` en **TODAS** las respuestas `.js` y `.wasm` (comprimidas y sin comprimir).
- Caché diferenciada: loader sin hash (`keroguard.min.js`) con `max-age=300`; activos con hash (`*.<8hex>.(js|wasm)`) con `max-age=31536000, immutable`.
- Front controller `RewriteRule ^kg/(challenge|verify|siteverify|public-key|health)$ kg/index.php?r=$1 [QSA,L]` (cabeceras de API emitidas desde PHP 8.6).
- Bloqueo `Require all denied` / `Deny from all` sobre `.sqlite*`, `.key`, `.pem`, `.env`, `.lock` como **segunda línea** (los archivos reales siempre van fuera de `public_html`).
