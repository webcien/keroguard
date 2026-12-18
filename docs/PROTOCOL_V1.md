# Especificación Formal del Protocolo **KeroGuard v1** (`PROTOCOL_V1`)

> **Versión del protocolo:** `v = 1`  
> **Estado:** Especificación normativa Fase 0 (contrato único para Rust `core-wasm`, TypeScript `client-sdk`, PHP 8.6 `server-php` y conectores PHP 8.3+).  
> **Regla de oro:** Toda constante, codificación o vector de prueba en `tests/vectors/` debe coincidir bit a bit con esta especificación.

---

## 1. Convenciones Generales

- **Versión explícita:** Todos los payloads de protocolo incluyen `"v": 1`. Cualquier versión desconocida se rechaza con HTTP `400`.
- **Codificación de texto y binarios:**
  - JSON en UTF-8 estricto (`JSON_THROW_ON_ERROR`).
  - Binarios en JSON: **Base64url sin relleno (`=`)** según RFC 4648 §5, salvo campos explícitamente indicados como `hex` minúsculas (`salt`).
  - Enteros binarios en PoW y códec: **little-endian** sin signo (`u16_le`, `u64_le`) o **ULEB128 / ZigZag** según sección 5.
  - Timestamps (`iat`, `exp`): segundos Unix UTC enteros (64-bit). En PHP 8.6, TTLs y duraciones se representan internamente con `\Time\Duration`.
- **Identificadores:**
  - `siteId`: cadena ASCII `^[a-z0-9][a-z0-9_-]{2,47}$` (ej. `kg_site_a`).
  - `action`: cadena ASCII `^[a-z0-9][a-z0-9_.:-]{0,63}$` (ej. `login`, `signup`, `comment`, `checkout`).
  - `cid` (Challenge ID) y `jti` (Token ID): 16 bytes aleatorios (`random_bytes(16)`) codificados en base64url (22 caracteres).
  - `kid` (Key ID): cadena corta ASCII para rotación sin interrupción (ej. `2026-12`).

---

## 2. Jerarquía de Claves y Derivación Multi-Tenant (`KeyRing`)

1. **Clave maestra (`master_key`):** 32 bytes generados con `random_bytes(32)`, almacenados **fuera del webroot** (`chmod 0600`), indexados por `kid` (permite mantener clave activa + clave anterior durante la rotación).
2. **Derivación por propósito (PHP `libsodium` KDF):**
   ```text
   purpose_key = sodium_crypto_kdf_derive_from_key(32, subkey_id, context_8b, master_key)
   ```
   | Propósito | `subkey_id` | `context_8b` (exactamente 8 bytes ASCII) |
   | :--- | :---: | :--- |
   | Clave raíz de MAC de desafío | `1` | `KGCHMAC1` |
   | Clave raíz de PASETO `v4.local` | `2` | `KGPASET1` |
   | Clave raíz de sal de seudonimización | `3` | `KGRATEP1` |
   | Semilla raíz Ed25519 (`v4.public`) | `4` | `KGSIGED1` |
3. **Derivación por tenant (`site_id`):**
   ```text
   tenant_key = sodium_crypto_generichash(utf8("kg:tenant:v1:" || site_id), purpose_key, 32)
   ```
   - Cada tenant obtiene `tenant_challenge_key` (32 B) y `tenant_paseto_local_key` (32 B) completamente independientes.
   - Para `v4.public` (Ed25519), el par de claves del Hub se deriva determinísticamente desde `purpose_key(subkey_id=4, "KGSIGED1")` vía `sodium_crypto_sign_seed_keypair()` o se carga como par Ed25519 dedicado por `kid`, exponiendo únicamente la clave pública en `/kg/public-key`.

---

## 3. Contratos HTTP y Reglas de Transporte

### 3.1 CORS y Preflight (`CorsGuard`)
- En endpoints dinámicos (`/kg/challenge`, `/kg/verify`):
  - Normalizar y validar `Origin` mediante `Uri\WhatWg\Url` contra la lista blanca `SiteConfig::$allowedOrigins` del `siteId`.
  - Devolver `Access-Control-Allow-Origin: <origin_exacto>` y `Vary: Origin`. **Nunca** emitir `*` en endpoints dinámicos.
  - Responder `OPTIONS` con `204 No Content`, `Access-Control-Allow-Methods: POST, OPTIONS`, `Access-Control-Allow-Headers: Content-Type`, y `Access-Control-Max-Age: 600`.
  - Aceptar tanto `Content-Type: application/json` como `Content-Type: text/plain` (payload JSON UTF-8 válido) para permitir peticiones CORS simples sin *preflight*.
  - Emitir `Cache-Control: no-store` en todas las respuestas dinámicas (`/kg/challenge`, `/kg/verify`, `/kg/siteverify`, `/kg/health`).
- **Límite duro de tamaño:** Todo cuerpo de petición en `/kg/challenge` y `/kg/verify` debe ser **`≤ 16,384 bytes` (`16 KB`)**; si excede el límite, responder inmediatamente `413 Payload Too Large` antes de decodificar JSON.

### 3.2 `POST /kg/challenge` (100% sin estado)
- **Autenticación:** Pública (`siteId` + `Origin` autorizado). **0 escrituras en SQLite.**
- **Request:**
  ```json
  {
    "v": 1,
    "siteId": "kg_site_a",
    "action": "signup"
  }
  ```
- **Response (`200 OK`):**
  ```json
  {
    "v": 1,
    "cid": "k3J9w8...22chars",
    "kid": "2026-12",
    "salt": "0123456789abcdef0123456789abcdef",
    "profile": "blake2b_k16",
    "k": 16,
    "d": 10,
    "m": 0,
    "t": 0,
    "iat": 1797457880,
    "exp": 1797458000,
    "mac": "<base64url_32bytes>"
  }
  ```
  - `salt`: 16 bytes aleatorios en `hex` minúsculas (32 caracteres).
  - Para `profile = "blake2b_k16"`: `k = 16`, `d` ∈ `[8, 18]` (acotado con `clamp()`), `m = 0`, `t = 0`.
  - Para `profile = "argon2id_lite"`: `k = 1`, `d` ∈ `[4, 8]`, `m` ∈ `[1024, 4096]` (KiB), `t = 1`.
  - TTL por defecto: `120` segundos (`Duration::fromSeconds(120)`).

#### Cálculo exacto del `ChallengeMac`
Cadena canónica UTF-8 separada por `|` (sin espacios ni saltos):
```text
canonical = "kg:ch:v1|" || kid || "|" || siteId || "|" || origin_hash || "|" || action || "|"
         || cid || "|" || salt || "|" || profile || "|" || k || "|" || d || "|" || m || "|"
         || t || "|" || iat || "|" || exp
```
Donde:
- `origin_hash = base64url(sodium_crypto_generichash(utf8(normalized_origin), "", 16))` (16 bytes / 128 bits).
- `mac = base64url(sodium_crypto_generichash(utf8(canonical), tenant_challenge_key, 32))`.
- Verificación obligatoria en tiempo constante con `hash_equals()`.

### 3.3 `POST /kg/verify` (Sin oráculo + Consumo atómico)
- **Autenticación:** Pública (`siteId` + `Origin` autorizado).
- **Request:**
  ```json
  {
    "v": 1,
    "siteId": "kg_site_a",
    "action": "signup",
    "cid": "k3J9w8...22chars",
    "kid": "2026-12",
    "salt": "0123456789abcdef0123456789abcdef",
    "profile": "blake2b_k16",
    "k": 16,
    "d": 10,
    "m": 0,
    "t": 0,
    "iat": 1797457880,
    "exp": 1797458000,
    "mac": "<base64url_32bytes>",
    "solutions": [1042, 88, 9123, ...],
    "powMs": 145,
    "events": "<base64url_delta_varint>",
    "formSchemaHash": "<base64url_32bytes_o_null>",
    "formHash": "<base64url_32bytes_o_null>",
    "stepUp": null
  }
  ```
- **Orden estricto de validación (barato → caro, NO alterable):**
  1. **Tamaño y sintaxis:** cuerpo `≤ 16,384 bytes`, JSON válido, `"v" === 1`, tipos y rangos obligatorios (`solutions` con exactamente `k` enteros `0..2^53-1`).
  2. **Tenant y Origen:** `siteId` existe en `TenantRegistry` y `Origin` normalizado (`Uri\WhatWg\Url`) está en `allowedOrigins`.
  3. **Integridad y TTL:** comprobar `now <= exp` y `now >= iat - 5` (tolerancia mínima de reloj), y verificar `ChallengeMac` con `hash_equals()` usando el `kid` indicado.
  4. **Verificación PoW:** verificar `solutions` según `profile` (`< 0.2 ms` en `blake2b_k16`; `1–5 ms` en `argon2id_lite`). Si falla, rechazar con `403` (`{ "error": "invalid_proof" }`) **sin** escribir en SQLite ni evaluar la traza.
  5. **Consumo atómico anti-replay:** ejecutar un único `INSERT INTO spent_challenges (site_id, cid, exp) VALUES (?, ?, ?)` en el SQLite del tenant. Si ocurre violación de clave primaria (`23000`), responder `409 Conflict` (`{ "error": "challenge_spent" }`). **Prohibido hacer `SELECT` antes de `INSERT`.**
  6. **Extracción y puntuación server-side:** decodificar `events` (`TraceDecoder`), ejecutar `FeatureExtractor` + `RiskPipeline` (log-odds + `reason codes`) y sellar el token PASETO v4.
- **Response (`200 OK`, CERO ORÁCULOS):**
  - Caso nominal o clasificado (`allow`, `honeypot` o `deny` — el navegador **no puede distinguirlos**):
    ```json
    {
      "v": 1,
      "status": "ready",
      "token": "v4.local.<payload_cifrado>.<footer_b64url>",
      "exp": 1797458120
    }
    ```
  - Caso fracción de zona gris seleccionada (con *jitter*):
    ```json
    {
      "v": 1,
      "status": "step_up",
      "mode": "accessible_pow",
      "challenge": { "...nuevo desafío encadenado con nuevo cid y MAC..." }
    }
    ```
  - **Prohibición absoluta:** `/kg/verify` jamás devuelve `verdict`, `class`, `riskScore`, `reasons`, `deny` ni `honeypot`.

### 3.4 `POST /kg/siteverify` (Server-to-Server)
- **Autenticación:** `Authorization: Bearer <site_secret>` (comparación de hash en tiempo constante).
- **Request:**
  ```json
  {
    "v": 1,
    "token": "v4.local...",
    "expectedAction": "signup",
    "expectedOrigin": "https://sitioa.com",
    "formHash": "<base64url_32bytes_o_null>",
    "formSchemaHash": "<base64url_32bytes_o_null>"
  }
  ```
- **Validaciones en servidor:**
  1. Autenticar `site_secret` y resolver `SiteConfig` del tenant.
  2. Descifrar y autenticar el token PASETO `v4.local` usando la clave derivada del tenant (correspondiente al `kid` del footer) y la aserción implícita (`site_id` + `origin_hash`).
  3. Comprobar `exp >= now`, `token.site_id === site.siteId`, `token.action === expectedAction` y `token.origin_hash === hash(normalize(expectedOrigin))`.
  4. Comprobar vinculación de formulario: si el token incluye `form_hash`, debe coincidir en tiempo constante con `formHash`; si incluye `form_schema_hash`, debe coincidir con `formSchemaHash`.
  5. **Consumo atómico:** `INSERT INTO spent_tokens (site_id, jti, exp) VALUES (?, ?, ?)`. Si ya fue consumido, devolver `valid: false, error: "token_spent"`.
- **Response (`200 OK`):**
  ```json
  {
    "v": 1,
    "valid": true,
    "verdict": "allow",
    "class": "HUMAN",
    "riskScore": 0.14,
    "reasons": ["pow_ok"],
    "monitorMode": false,
    "evaluatedAt": 1797458001
  }
  ```
  Valores válidos de `verdict`: `"allow" | "step_up" | "honeypot" | "deny"`.  
  Valores válidos de `class`: `"HUMAN" | "SIGNED_AGENT" | "BOT_SCRIPT" | "AUTOMATION_HEADLESS" | "AI_AGENT_CUA"`.

### 3.5 `GET /kg/public-key` (JWKS Ed25519)
- **Autenticación:** Pública (cacheable con `Cache-Control: public, max-age=300`, `ETag`).
- **Response (`200 OK`):**
  ```json
  {
    "keys": [
      {
        "kid": "2026-12",
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "x": "<base64url_32bytes_pubkey>"
      }
    ]
  }
  ```

### 3.6 `GET /kg/health` (Administrativo)
- **Autenticación:** Obligatoria `Authorization: Bearer <admin_key>` (`401` si falta o no coincide). Nunca exponer versión de PHP ni rutas internas sin autenticación.
- **Response (`200 OK`):**
  ```json
  {
    "v": 1,
    "status": "ok",
    "storage": "sqlite-wal",
    "tenants": 12
  }
  ```

---

## 4. Especificación Criptográfica (PoW, PASETO v4 y `form_hash`)

### 4.1 PoW Perfil 1: `blake2b_k16` (Baja varianza)
- **Parámetros:** `salt` (16 bytes decodificados desde hex), `cid` (UTF-8), `k` (por defecto `16`), `d` (bits cero iniciales, `1 <= d <= 32`).
- **Entrada por sub-desafío `i` (`0 <= i < k`):**
  ```text
  msg_i = salt_bytes (16 B) || utf8(cid) || u16_le(i) || u64_le(nonce_i)
  ```
- **Función hash:** BLAKE2b-256 sin clave (`out_len = 32` bytes). En PHP: `sodium_crypto_generichash($msg_i, '', 32)`. En Rust: `blake2b` 256-bit sin clave.
- **Condición de validez:** El digest de 32 bytes `H` tiene al menos `d` bits `0` consecutivos desde el bit más significativo del byte `H[0]` (big-endian bit order):
  - Bytes completos: `full = intdiv($d, 8)`, los bytes `H[0..full-1]` son `0x00`.
  - Bits restantes: `rem = $d % 8`; si `rem > 0`, `(ord(H[full]) & (0xFF << (8 - rem))) === 0`.

### 4.2 PoW Perfil 2: `argon2id_lite` (*Memory-Hard* real)
- **Parámetros:** `salt` (16 bytes exactos, `SODIUM_CRYPTO_PWHASH_SALTBYTES`), `cid` (UTF-8), `m` (KiB, `1024..4096`), `t = 1`, `p = 1`, `d` (`1 <= d <= 16`).
- **Entrada:**
  ```text
  password = utf8(cid) || 0x3A (":") || u64_le(nonce)
  ```
- **Función hash:** Argon2id v1.3 (`out_len = 32` bytes, `memlimit = m * 1024`, `opslimit = t`, `parallelism = 1`).
  - Cada intento DEBE asignar/sobrescribir memoria fresca; prohibido reutilizar una tabla compartida entre nonces.
  - En PHP 8.6: `sodium_crypto_pwhash(32, $password, $saltBytes, $t, $m * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)`.
- **Condición de validez:** Idéntica regla de `d` bits cero iniciales sobre los 32 bytes resultantes.

### 4.3 Tokens **PASETO v4** (`v4.local` y `v4.public`)
Implementación estrictamente conforme a la especificación oficial PASETO v4 usando `libsodium` en PHP 8.6:
- **PAE (Pre-Authentication Encoding):**
  ```text
  PAE(pieces) = u64_le(count(pieces)) || concat(u64_le(len(p)) || p for p in pieces)
  ```
- **Footer (JSON UTF-8 codificado en base64url):** `{"kid":"2026-12","v":1}`.
- **Aserción implícita (`i`, nunca incluida en el token pero autenticada):**
  ```text
  implicit = utf8("kg:paseto:v1|" || site_id || "|" || origin_hash)
  ```
- **`v4.local`:**
  - Header `h = "v4.local."`.
  - Nonce aleatorio `n` de 32 bytes (`random_bytes(32)`).
  - Subclaves derivadas con BLAKE2b con clave `k` (32 B):
    - `tmp = BLAKE2b-56(key=k, msg="paseto-encryption-key" || n)` → `Ek = tmp[0..31]`, `n2 = tmp[32..55]` (24 B).
    - `Ak = BLAKE2b-32(key=k, msg="paseto-auth-key-for-aead" || n)`.
  - Cifrado: `c = sodium_crypto_stream_xchacha20_xor($plaintext, $n2, $Ek)`.
  - Autenticación: `t = BLAKE2b-32(key=Ak, msg=PAE([h, n, c, footer, implicit]))`.
  - Token: `"v4.local." || base64url(n || c || t) || "." || base64url(footer)`.
- **`v4.public`:**
  - Header `h = "v4.public."`.
  - `m2 = PAE([h, message, footer, implicit])`.
  - `sig = sodium_crypto_sign_detached($m2, $secretKeyEd25519)` (64 B).
  - Token: `"v4.public." || base64url(message || sig) || "." || base64url(footer)`.
- **Claims JSON dentro del payload (`plaintext` / `message`):**
  ```json
  {
    "v": 1,
    "jti": "<b64url_16B>",
    "site_id": "kg_site_a",
    "action": "signup",
    "origin_hash": "<b64url_16B>",
    "form_schema_hash": "<b64url_32B_o_null>",
    "form_hash": "<b64url_32B_o_null>",
    "verdict": "allow",
    "class": "HUMAN",
    "risk_score": 0.14,
    "reasons": ["pow_ok"],
    "monitor_mode": false,
    "iat": 1797458000,
    "exp": 1797458120
  }
  ```

### 4.4 Cálculo Canónico de `form_schema_hash` y `form_hash`
- **`form_schema_hash` (estructura del formulario, usado en pre-verificación):**
  - Tomar los nombres únicos de campos relevantes del `<form>` (excluyendo `kg_token`, `kg_form_hash` y campos `type="hidden"` de KeroGuard), ordenarlos lexicográficamente por código UTF-8 (`strcmp`), unirlos con `\n`:
  - `form_schema_hash = base64url(SHA-256(utf8("kg:schema:v1|" || action || "|" || joined_sorted_names)))`.
- **`form_hash` (vinculación al contenido al enviar, mitigación de *token relay*):**
  - Para cada campo seleccionado (excluyendo contraseñas si el integrador opta por hashear solo campos públicos o hasheando localmente sin enviar texto claro), normalizar saltos de línea `\r\n` → `\n`, ordenar pares `(name, value)` por `name` UTF-8 ascendente y construir `"kg:form:v1|" || action || "|" || concat(name || "=" || value || "\0")`.
  - `form_hash = base64url(SHA-256(utf8(canonical)))`.
  - En acciones críticas con verificación al enviar, `form_hash` se incluye en el token PASETO; en modo pre-verificación, el SDK lo envía en `kg_form_hash` y el conector PHP 8.3+ verifica coincidencia en tiempo constante contra los campos POST recibidos antes de llamar a `/kg/siteverify`.

---

## 5. Códec Binario de Traza de Eventos (`v1`, Delta + Varint)

Diseñado para ocupar **`1–3 KB`** (objetivo 150–400 eventos), implementado en Rust (`packages/core-wasm/src/codec.rs`) y decodificado en PHP 8.6 (`packages/server-php/src/Engine/TraceDecoder.php`).

**Prohibición de privacidad:** El códec **no** tiene campos para `event.key`, `event.code`, texto escrito, ni coordenadas absolutas de pantalla.

### 5.1 Formato binario
1. **Cabecera:**
   - `version` (`u8`): `0x01`
   - `flags` (`u8`): bit 0 = `reduced_motion`, bit 1 = `touch_capable`, bit 2 = `autofill_detected`, bits 3–7 = `0`
   - `event_count` (`uleb128`): `0..512` (límite duro en servidor: rechazar `> 512`)
   - `duration_ms` (`uleb128`): duración total de captura en ms
2. **Secuencia de `event_count` registros (deltas respecto al evento anterior):**
   - `type_flags` (`u8`):
     - bits 0–3: tipo de evento (`0=pointermove`, `1=pointerdown`, `2=pointerup`, `3=click`, `4=focus`, `5=blur`, `6=input_meta`, `7=scroll`, `8=keydown_meta`, `9=visibility`)
     - bit 4: `isTrusted` (`1` = true, `0` = false)
     - bits 5–6: `pointerType` (`0=unknown/key`, `1=mouse`, `2=touch`, `3=pen`)
     - bit 7: `coalesced` (`1` si proviene de `getCoalescedEvents`)
   - `dt_ms` (`uleb128`): delta temporal no negativo en milisegundos desde el evento previo
   - `dx_q` (`zigzag + uleb128`): delta relativo horizontal cuantizado (pasos de 2 px)
   - `dy_q` (`zigzag + uleb128`): delta relativo vertical cuantizado (pasos de 2 px)
   - `rel_x_q8` (`u8`): posición X normalizada al *bounding box* del elemento objetivo (`0..255`, `255` si no aplica)
   - `rel_y_q8` (`u8`): posición Y normalizada al *bounding box* del elemento objetivo (`0..255`, `255` si no aplica)

*ZigZag para enteros con signo `n`: `encode(n) = (n << 1) ^ (n >> 31)`; `decode(u) = (u >>> 1) ^ -(u & 1)`.*

---

## 6. Esquema de Persistencia SQLite (Aislado por Tenant)

### 6.1 Base por tenant (`sqlite/kg_<site_id>.sqlite`)
Pragmas obligatorios al abrir conexión:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
```
*(Si `WAL` no es soportado en NFS, degradar automáticamente a `PRAGMA journal_mode = DELETE;` y registrar advertencia).*

```sql
CREATE TABLE IF NOT EXISTS spent_challenges (
    site_id TEXT NOT NULL,
    cid     TEXT NOT NULL,
    exp     INTEGER NOT NULL,
    PRIMARY KEY (site_id, cid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_spent_challenges_exp ON spent_challenges (exp);

CREATE TABLE IF NOT EXISTS spent_tokens (
    site_id TEXT NOT NULL,
    jti     TEXT NOT NULL,
    exp     INTEGER NOT NULL,
    PRIMARY KEY (site_id, jti)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_spent_tokens_exp ON spent_tokens (exp);

CREATE TABLE IF NOT EXISTS rate_counters (
    bucket_key   TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    hits         INTEGER NOT NULL DEFAULT 1,
    exp          INTEGER NOT NULL,
    PRIMARY KEY (bucket_key, window_start)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_rate_counters_exp ON rate_counters (exp);
```

### 6.2 Base de registro (`sqlite/registry.sqlite`)
Almacena la configuración de tenants (`site_id`, `allowed_origins_json`, `secret_hash`, `policies_json`, `opt_in_collective`, `monitor_mode`) y agregados anónimos de panel (retención máxima 30 días). **Nunca** almacena `master.key`.
