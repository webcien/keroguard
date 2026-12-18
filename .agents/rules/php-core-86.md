---
trigger: model_decision
description: Reglas estrictas de desarrollo para el núcleo PHP 8.6+ en packages/server-php/ (arquitectura, PSR-4, modelo log-odds, criptografía libsodium, SQLite WAL por tenant y calidad de código).
---

# Reglas de Dominio: Núcleo PHP 8.6+ (`packages/server-php/`)

## 1. Estándar del lenguaje y estructura
- Todo archivo PHP comienza con `<?php` y `declare(strict_types=1);`.
- **PSR-4 estricta:** Exactamente **1 clase, enum o interfaz por archivo** y su namespace debe coincidir con la ruta del directorio (nunca declarar dos clases en el mismo archivo ni colisionar `use` con declaraciones locales).
- **Cero dependencias de terceros en tiempo de ejecución** (`composer.json` solo exige `php >= 8.6`, `ext-sodium`, `ext-json`; `ext-pdo_sqlite` sugerida/preferida).
- Usar características de **PHP 8.6** solo donde aporten claridad o seguridad real:
  - Operador pipe `|>` + Aplicación Parcial de Funciones (`?`) + `clamp()` para el pipeline explicable en `RiskPipeline`.
  - `\Time\Duration` para TTLs, ventanas temporales y duraciones (nunca mezclar `evaluatedAt` timestamp con `elapsed` duración).
  - Propiedades `readonly` con valores por defecto en DTOs de configuración (`PolicyConfig`, `ActionPolicy`, `SiteConfig`).
  - `Uri\WhatWg\Url` en `CorsGuard` para normalizar `Origin`/`Referer`.
  - `#[\Override]` en constantes sobrescritas y `__debugInfo()` en DTOs/Enums para **redactar claves, secretos y tokens** en trazas de error.
  - `#[\NoDiscard]` en métodos de verificación **siempre acompañado** de `VerificationResult::assertAllowed()` (que lanza `VerificationDeniedException`) para impedir que un integrador almacene el objeto e ignore el veredicto.

## 2. Motor de decisión y extracción server-side
- **Toda extracción de características y puntuación ocurre en PHP 8.6**, nunca en el cliente.
- Implementar `RiskPipeline` como un **modelo aditivo en log-odds** sobre una lista de `Signal(code, logOdds, evidence)` → `sigmoid()` → `clamp(min: 0.0, max: 1.0)`. Prohibido encadenar transformaciones opacas `float -> float` sin `reason codes`.
- Aplicar **salida temprana (*early return*)** si `!$ctx->powValid` o si se trata de un `SIGNED_AGENT` válido (IETF Web Bot Auth).
- Respetar el **Modo Monitor (`monitorMode: true` por defecto en sitios nuevos)**: calcular `riskScore`, `classification` y `reasons` normalmente, registrar agregados y devolver `Verdict::Allow` con `monitorMode: true`.
- Señales compartidas con tecnologías de apoyo (clic en centro del *bounding box*, falta de `pointerover`, llenado masivo por autocompletado, trayectorias suaves, redondeo de reloj) tienen **peso individual bajo y jamás bloquean solas**.

## 3. Almacenamiento, concurrencia y seguridad de streams
- **1 archivo SQLite por tenant** (`SqliteTenantStore`) para estado caliente (`spent_challenges`, `spent_tokens`, contadores); un archivo separado para `registry.sqlite`.
- Configurar SQLite siempre con `PRAGMA journal_mode = WAL;`, `PRAGMA synchronous = NORMAL;`, `PRAGMA busy_timeout = 5000;`, con fallback automático a `DELETE` si falla WAL en NFS.
- **Anti-replay atómico obligatorio:** usar una sola sentencia `INSERT INTO spent_challenges (site_id, cid, exp) VALUES (?, ?, ?)` con `PRIMARY KEY (site_id, cid)`. Capturar la violación de unicidad (`23000`) como *replay*. Prohibido hacer `SELECT` antes de `INSERT`.
- **Nunca usar APCu para anti-replay.** APCu solo se permite como caché opcional de lectura (`TenantRegistry`) o contadores de *rate-limit*.
- En `AtomicFileStore` (fallback con `flock(LOCK_EX)`), **comprobar siempre el retorno booleano de `file_put_contents()` y `fclose()`** (estrictos en PHP 8.6) y fallar cerrado (*fail-closed*) ante fallo de persistencia de seguridad.
- Recolección de basura probabilística (`~1%` de peticiones, `< 2 ms`, eliminando registros con `exp < now`) sin depender de cron jobs.

## 4. Puertas de calidad obligatorias
- **PHPStan en nivel máximo (`level: max`)** con 0 errores y 0 supresiones injustificadas.
- **PHPUnit 12** cubriendo: vectores criptográficos compartidos con Rust, pruebas de *replay* concurrente, orden barato→caro, aislamiento entre tenants y redacción de secretos en `__debugInfo()`.
- Presupuestos: verificación estándar p95 `≤ 2 ms`, Argon2id `≤ 6 ms`, memoria por petición `≤ 8 MB`.
