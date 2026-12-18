# Auditoría Interna de Criptografía, Seguridad y Accesibilidad — **KeroGuard v1.0.0**

> **Fecha de cierre:** Diciembre 2026  
> **Alcance:** Auditoría completa previa a release `v1.0.0` conforme a `AGENTS.md`, `/security-audit-change`, `/cross-lang-test-vectors`, `/build-and-verify-budgets` y `/accessibility-and-hosting-check`.

---

## 1. Auditoría de Criptografía y Protocolo v1

| Control | Implementación Verificada | Estado |
| :--- | :--- | :---: |
| **Sin primitivas criptográficas propias** | 100% `libsodium` (`sodium_crypto_generichash`, `sodium_crypto_pwhash`, `sodium_crypto_kdf_derive_from_key`, `sodium_crypto_stream_xchacha20_xor`, `sodium_crypto_sign_detached`). | **VERIFICADO** |
| **Jerarquía de claves y aislamiento multi-tenant** | `KeyRing` deriva subclaves por propósito (`KGCHMAC1`, `KGPASET1`, `KGRATEP1`, `KGSIGED1`) + dominio por `site_id`. Clave maestra de 32 B fuera de `public/` (`0600`), rotación por `kid`, redactada en `__debugInfo()`. | **VERIFICADO** |
| **PASETO v4 estándar (`v4.local` y `v4.public`)** | Cumple PAE, XChaCha20 + BLAKE2b-256 (local), Ed25519 + JWKS `/kg/public-key` (public), footer JSON `{kid, v}`, aserción implícita `site_id \| origin_hash`, vinculación `action`, `form_schema_hash`, `form_hash`. | **VERIFICADO** |
| **PoW honesto y de baja varianza** | `blake2b_k16` (16 sub-desafíos independientes, p95 PHP **0.031 ms**) y `argon2id_lite` (RFC 9106 v1.3 con memoria fresca 1–4 MiB por intento, p95 PHP **0.963 ms**). Cero tablas compartidas. | **VERIFICADO** |
| **Paridad criptográfica entre lenguajes** | **73+ vectores deterministas** en `tests/vectors/` (`pow_blake2b_k16.json`, `pow_argon2id_lite.json`, `event_codec_v1.json`, `paseto_v4_and_mac.json`) verificados 100% en Rust, TypeScript, PHP 8.6, PHP 8.3, Node.js y Python. | **VERIFICADO** |

## 2. Auditoría de Protocolo, Anti-Replay y Hosting Compartido

| Control | Implementación Verificada | Estado |
| :--- | :--- | :---: |
| **Cero oráculos en `/kg/verify`** | Nunca devuelve `verdict`, `class`, `riskScore`, `reasons`, `deny` ni `honeypot` al navegador (validado en `HttpFlowTest`, `StepUpFlowTest` y `run-redteam.mjs`). | **VERIFICADO** |
| **Orden estricto barato→caro + `INSERT` atómico** | `≤ 16 KB` → JSON → `siteId`+`Origin` (`Uri\WhatWg\Url`) → TTL+MAC (`hash_equals`) → PoW → `INSERT` único por `PRIMARY KEY` → scoring. **0 replays** en carreras concurrentes (12 procesos PHP y 10 hilos HTTP). | **VERIFICADO** |
| **Cero APCu para estado de seguridad** | Cascada `SqliteTenantStore` (1 `.sqlite` WAL por tenant → fallback DELETE) → `AtomicFileStore` (`flock` + validación estricta `file_put_contents`/`fclose`) → fail-closed. | **VERIFICADO** |
| **Aislamiento «vecino ruidoso»** | Saturar Tenant A con 800 escrituras concurrentes degradó p95 de Tenant B en solo **+0.036 ms** (`0.167 ms → 0.204 ms`) con **0 `database is locked`**. | **VERIFICADO** |
| **CORS, CGNAT, Web Bot Auth y Admin** | `CorsGuard` nunca emite `*` en `/kg/*` y siempre emite `Vary: Origin`. CGNAT nunca bloquea duro por `/24`. Defensa colectiva `opt-in`. `WebBotAuthVerifier` valida RFC 9421 Ed25519 contra claves autorizadas. `/kg/health` y `/kg/admin.php` exigen `Bearer <admin_key>` (panel desactivado por defecto). | **VERIFICADO** |
| **`.htaccess` Apache 2.4 / LiteSpeed** | `Options -Indexes`, MIME `application/wasm` & `text/javascript`, 4 variantes `.br/.gz` + `[E=no-gzip:1]`, `Vary: Accept-Encoding` en todas las respuestas, reenvío `HTTP_AUTHORIZATION`, caché 5m vs `immutable`, bloqueo de `.sqlite*`/`.key`/`.env`/`.lock`, **cero `COOP`/`COEP`**. | **VERIFICADO** |

## 3. Auditoría de Accesibilidad WCAG 2.2 AA y Presupuestos

| Control | Resultado Medido | Presupuesto | Estado |
| :--- | :--- | :---: | :---: |
| **`core.<hash>.wasm.br`** | **10,520 B (10.27 KB)** (sin threads/atomics) | `≤ 20 KB` | **OK** |
| **SDK cliente (`loader` + `sdk.<hash>.js.br`)** | **7,698 B (7.52 KB)** (0 deps runtime, ES2022 + ES2026 feature detection) | `≤ 10 KB` | **OK** |
| **Verificación PHP 8.6 (400 eventos + CUSUM + log-odds)** | **p95 = 1.381 ms** · RAM **4.00 MB** | `≤ 2 ms` · `≤ 8 MB` | **OK** |
| **`axe-core` WCAG 2.2 AA (`es`/`en`/`pt`, 8 estados)** | **0 violaciones** (24 auditorías) + **0 bloqueos** en cohortes `keyboard_at` y `autofill` | `0` errores / `0` bloqueos | **OK** |
