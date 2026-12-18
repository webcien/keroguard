---
description: Constitución técnica, invariantes arquitectónicos y mapa de reglas/workflows obligatorios para cualquier IA que desarrolle código en KeroGuard v2.0.
---

# AGENTS.md — Constitución de Ingeniería de **KeroGuard**

> **Fuente de verdad del proyecto:** [PLAN_DESARROLLO_KEROGUARD.md](./PLAN_DESARROLLO_KEROGUARD.md) (v2.0).  
> Antes de escribir o modificar código, **toda IA** (Antigravity, Claude Code, Cursor, Codex, Copilot, etc.) DEBE cumplir estos invariantes y consultar las reglas de dominio (`.agents/rules/`) y workflows/skills (`.agents/skills/`) correspondientes.

---

## 1. Los 10 Invariantes No Negociables

Romper cualquiera de estos puntos se considera un **defecto crítico bloqueante**:

1. **Frontera estricta de versiones PHP:**
   - `packages/server-php/` (núcleo y Hub): **PHP ≥ 8.6** con `declare(strict_types=1);` y PSR-4 estricta (1 clase/enum/interfaz por archivo).
   - `packages/connectors/` (WordPress, Laravel, cliente HTTP `/kg/siteverify`): **PHP ≥ 8.3** (prohibido usar sintaxis exclusiva de PHP 8.5/8.6 como `|>`, PFA `?`, `\Time\Duration`, `clamp()`, `Uri\WhatWg\Url`).
   - `deploy/setup-check.php`: sintaxis PHP básica retrocompatible (sin *parse errors* en PHP < 8.6) para diagnosticar el entorno y probar `flock()` multi-proceso.
2. **El servidor es el único juez; el cliente es solo sensor y pagador:**
   - El cliente (TS + Rust WASM) **jamás** calcula puntuaciones, **jamás** aplica MACs de integridad con claves embebidas y **jamás** envía promedios precalculados como verdad.
   - El cliente envía una **traza cuantizada de eventos** (`1–3 KB`, sin teclas, texto ni coordenadas absolutas) y la solución PoW. **PHP 8.6** extrae características, verifica coherencia cruzada y puntúa con un **modelo aditivo en log-odds + `reason codes`**.
3. **Cero oráculos en `/kg/verify`:**
   - `/kg/verify` **nunca** expone `deny`, `honeypot`, ni puntuaciones numéricas al navegador. Si el PoW es válido, devuelve un **token PASETO v4 opaco** (`status: "ready"`) con el veredicto cifrado, o un `step_up` con *jitter*. Solo el servidor conoce el veredicto real (en `/kg/siteverify` o backend local).
4. **Orden barato → caro y anti-replay atómico:**
   - Todo handler de verificación valida estrictamente en este orden: **1)** límite de tamaño (`≤ 16 KB`) y JSON válido → **2)** `siteId` y `Origin` permitido → **3)** MAC con clave + TTL → **4)** verificación PoW → **5)** **`INSERT` atómico** en `spent_challenges` (`PRIMARY KEY (site_id, cid)`) en el primer intento (nunca `SELECT` seguido de `INSERT`) → **6)** extracción de características y puntuación.
5. **Estado de seguridad sin APCu y aislado por tenant:**
   - Anti-replay (`spent_challenges`, `spent_tokens`) vive **únicamente** en `SQLite WAL (1 archivo por tenant) → SQLite DELETE → AtomicFileStore (flock)`. **APCu jamás se usa para estado de seguridad** (solo caché opcional de lectura y *rate-limit*).
   - Las claves maestras y archivos `.sqlite` residen **siempre fuera de `public_html`** (`chmod 0600`).
6. **Criptografía estándar (`libsodium` + PASETO v4):**
   - Prohibido inventar formatos criptográficos propios o usar hashes sin clave como MAC.
   - Usar `sodium_crypto_generichash($msg, $key)` (MAC con clave), `sodium_crypto_kdf_derive_from_key()` (claves derivadas por tenant), **PASETO `v4.local`** (`XChaCha20-Poly1305` + `BLAKE2b`) y **`v4.public`** (`Ed25519` con JWKS y `kid`). Vincular tokens a `site_id`, `origin_hash`, `action` y `form_hash`.
7. **PoW honesto y de baja varianza:**
   - Usar únicamente los dos perfiles aprobados: `blake2b_k16` (16 sub-desafíos independientes, `< 0.2 ms` en PHP) y `argon2id_lite` (memoria fresca por intento, `sodium_crypto_pwhash` en PHP). Nunca reutilizar una tabla compartida común a todos los nonces.
8. **Compatibilidad real con Hosting Compartido (Apache 2.4 / LiteSpeed):**
   - **0 dependencias externas en runtime**, **0 demonios/Docker/Redis/Cron obligatorios**.
   - Rust WASM es **monohilo dentro de Blob Web Worker** (prohibido exigir `SharedArrayBuffer`, `COOP` o `COEP`).
   - Rate-limiting multigranular compatible con CGNAT (`/32`+`/24`, `/64`+`/56`+`/48`) **solo eleva dificultad PoW, nunca bloquea por `/24`**. Defensa colectiva entre dominios es estrictamente **`opt-in`**.
9. **Accesibilidad WCAG 2.2 AA y Privacidad rigurosa:**
   - Señales compartidas con tecnologías de apoyo (clic centrado, ausencia de `pointerover`, autocompletado/pegado, trayectorias suaves) **nunca bloquean solas**.
   - El modo accesible es un **camino de costo sin ventanas de tiempo** (PoW extendido + `aria-live`), con `i18n` (`es`/`en`/`pt`) y cumplimiento de WCAG `2.2.1`, `2.3.1`, `2.5.1`, `2.5.7` y `3.3.8`.
   - Usar siempre el término **seudonimización** (no anonimización) para hashes de subred con sal diaria; cero cookies de rastreo y cero fingerprinting entre sitios.
10. **Presupuestos y puertas de calidad obligatorias:**
    - `core.<hash>.wasm.br ≤ 20 KB` · SDK cliente `≤ 10 KB` Brotli · verificación PHP 8.6 p95 `≤ 2 ms` (estándar) · RAM `≤ 8 MB`.
    - Ninguna tarea se da por terminada sin pasar análisis estático, tests unitarios y vectores de prueba cruzados (cuando aplica).

---

## 2. Reglas de Dominio (`.agents/rules/`)

Consulta obligatoriamente la regla correspondiente al paquete que vas a tocar:

| Paquete / Área | Archivo de Reglas |
| :--- | :--- |
| `packages/server-php/` (Núcleo PHP 8.6) | [.agents/rules/php-core-86.md](./.agents/rules/php-core-86.md) |
| `packages/connectors/` y `deploy/setup-check.php` (PHP 8.3+) | [.agents/rules/connectors-php83.md](./.agents/rules/connectors-php83.md) |
| `packages/core-wasm/` (Rust → WebAssembly) | [.agents/rules/rust-wasm.md](./.agents/rules/rust-wasm.md) |
| `packages/client-sdk/` (TypeScript 7.0 → ES2022/ES2026) | [.agents/rules/client-sdk-ts.md](./.agents/rules/client-sdk-ts.md) |
| Criptografía, Protocolo v1, Multi-Tenant y `.htaccess` | [.agents/rules/security-crypto-apache.md](./.agents/rules/security-crypto-apache.md) |

---

## 3. Workflows / Skills del Proyecto (`.agents/skills/`)

Sigue estos procedimientos paso a paso (invocables con `/<nombre>` en Antigravity o leyendo su `SKILL.md` en cualquier otra IA):

| Workflow / Skill | Cuándo usarlo |
| :--- | :--- |
| [implement-feature](./.agents/skills/implement-feature/SKILL.md) | Al implementar cualquier tarea o módulo de una fase del plan. |
| [security-audit-change](./.agents/skills/security-audit-change/SKILL.md) | Antes de cerrar cualquier cambio en criptografía, HTTP, CORS, storage o scoring. |
| [cross-lang-test-vectors](./.agents/skills/cross-lang-test-vectors/SKILL.md) | Al crear o modificar PoW, códec binario delta+varint, PASETO v4 o `form_hash`. |
| [build-and-verify-budgets](./.agents/skills/build-and-verify-budgets/SKILL.md) | Para compilar el monorepo, correr linters/tests y validar presupuestos de tamaño y rendimiento. |
| [accessibility-and-hosting-check](./.agents/skills/accessibility-and-hosting-check/SKILL.md) | Al tocar el widget, micro-desafíos, `.htaccess`, `setup-check.php` o empaquetado de hosting. |

---

## 4. Entorno de Desarrollo Local (Laragon + VirtualHost)

El desarrollo y las pruebas HTTP locales se ejecutan sobre **Windows + Laragon (Apache 2.4)** con un VirtualHost dedicado con **PHP 8.6**:

| Componente | Configuración local verificada |
| :--- | :--- |
| **Servidor Web / VirtualHost** | Laragon Apache `2.4.71` (`AllowOverride All`) → **`http://keroguard.test:8080`** (`ServerAlias *.keroguard.test`, config en `C:\laragon\etc\apache2\sites-enabled\keroguard.test.conf`). |
| **DocumentRoot (Webroot)** | `public/` (`D:/Users/juanm/Documents/Verificador-de-Humanos/public`). Los archivos sensibles (claves maestras y `.sqlite`) deben vivir siempre **fuera de `public/`** (Invariante 5). |
| **PHP 8.6 (Núcleo `server-php`)** | `C:\laragon\bin\php\php-8.6-nts-Win32-vs18-x64-latest\php.exe` (**PHP 8.6.1 NTS x64** con `sodium`, `json`, `pdo_sqlite`, `sqlite3`, `curl`, `mbstring` y `OPcache` activos). |
| **PHP 8.3 (Conectores `connectors`)** | `C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\php.exe` (**PHP 8.3.37**, usar para lint y tests de compatibilidad PHP 8.3+). |
| **Composer (Laragon)** | `C:\laragon\bin\composer\composer.phar` (no está en el `PATH` global; invocarlo con el binario de PHP de Laragon). |
| **Node.js / Rust** | Node.js `v24.20.0` + `npm`; Rust `1.99.0` + `cargo` con target `wasm32-unknown-unknown` instalado (`wasm-opt` pendiente de añadir al `PATH`). |

> **Advertencia crítica para IAs en terminal:** El comando `php` del `PATH` global de Windows apunta actualmente a `C:\xampp\php\php.exe` (PHP 8.5.10), **no** a Laragon. Al ejecutar CLI (`php -l`, PHPStan, PHPUnit, Composer) usar siempre la ruta explícita de Laragon (o anteponer `C:\laragon\bin\php\php-8.6-nts-Win32-vs18-x64-latest` al `$env:PATH` de la sesión):
> - Núcleo PHP 8.6: `& "C:\laragon\bin\php\php-8.6-nts-Win32-vs18-x64-latest\php.exe" ...`
> - Composer en PHP 8.6: `& "C:\laragon\bin\php\php-8.6-nts-Win32-vs18-x64-latest\php.exe" "C:\laragon\bin\composer\composer.phar" ...`
> - Conectores PHP 8.3: `& "C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\php.exe" ...`
