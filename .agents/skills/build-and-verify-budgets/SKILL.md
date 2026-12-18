---
name: build-and-verify-budgets
description: >-
  Monorepo build, static analysis, test execution, and strict size/performance
  budget verification for KeroGuard. Use before completing any task or PR to
  verify PHP 8.6 core, PHP 8.3+ connectors, Rust WASM <= 20 KB Brotli, and
  TypeScript SDK <= 10 KB Brotli.
---

# Workflow: Build, Calidad y Verificación de Presupuestos (`/build-and-verify-budgets`)

Ejecuta las puertas de verificación correspondientes a cada paquete modificado. Ningún presupuesto duro puede superarse sin aprobación explícita.

## 1. Núcleo PHP 8.6 (`packages/server-php/`)
1. Sintaxis y tipos estrictos:
   - Usar el binario PHP 8.6 de Laragon (`C:\laragon\bin\php\php-8.6-nts-Win32-vs18-x64-latest\php.exe`, ver sección 4 de `AGENTS.md`; evitar el `php` global de XAMPP) y comprobar versión ≥ 8.6.
   - Ejecutar análisis estático: `phpstan analyse --level=max` (objetivo: **0 errores**).
2. Pruebas unitarias e integración:
   - Ejecutar `phpunit` (incluyendo pruebas de concurrencia anti-replay en SQLite WAL y vectores compartidos).
3. Presupuestos a verificar:
   - Verificación estándar (`blake2b_k16` + extracción 400 eventos): p95 **≤ 2 ms**.
   - Verificación `argon2id_lite`: p95 **≤ 6 ms**.
   - Pico de memoria por petición: **≤ 8 MB**.
   - `composer.json` sin dependencias externas en `require`.

## 2. Conectores PHP 8.3+ (`packages/connectors/` y `deploy/setup-check.php`)
1. Validar compatibilidad estricta con **PHP 8.3** usando el binario PHP 8.3 de Laragon (`C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\php.exe` para lint/tests + PHPStan configurado con `phpVersion: 80300`):
   - Confirmar ausencia total de `|>`, PFA `?`, `\Time\Duration`, `clamp()` nativo sin helper, `Uri\WhatWg\Url`, `clone with` y property hooks.
2. Validar `deploy/setup-check.php` con lint estricto retrocompatible (sin características de PHP 8.1+ que causen *Parse Error* en entornos viejos).
3. Ejecutar pruebas unitarias de conectores (timeouts `1500 ms`, `failOpen`/`failClosed` por acción, manejo de `honeypot`).

## 3. Módulo Rust WASM (`packages/core-wasm/`)
1. Formato y linters:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test`
2. Build de producción y post-procesado:
   - `cargo build --target wasm32-unknown-unknown --release`
   - `wasm-opt -Oz --converge -o dist/core.<hash>.wasm target/wasm32-unknown-unknown/release/keroguard_core.wasm`
   - Comprimir a `.wasm.br` (Brotli nivel 11) y `.wasm.gz` (Gzip nivel 9).
3. **Presupuesto duro:** verificar que `core.<hash>.wasm.br` pesa **≤ 20 KB (20,480 bytes)**. Confirmar ausencia de instrucciones `atomics`/threads.

## 4. SDK Cliente (`packages/client-sdk/`)
1. Verificación de tipos con **TypeScript 7.0**:
   - `tsc --noEmit` (0 errores, `strict: true`, `types: []`, `erasableSyntaxOnly: true`).
2. Pruebas unitarias (`vitest run`) verificando tanto entorno con ES2026 nativo como simulando entorno ES2022 sin `Uint8Array.prototype.toBase64`.
3. Build con bundler (`target: "es2022"`) generando:
   - `keroguard.min.js` (+ `.br`/`.gz`, sin hash).
   - `sdk.<hash>.js` (+ `.br`/`.gz`, con hash).
4. **Presupuesto duro:** verificar que `(keroguard.min.js.br + sdk.<hash>.js.br)` pesa **≤ 10 KB (10,240 bytes)** y tiene **0 dependencias externas** en `package.json` (`dependencies`).

## 5. Reporte de Verificación
Presenta una tabla compacta con los resultados reales (sin estimar ni omitir fallos):
`Paquete | Lint/Tipos | Tests | Tamaño / Latencia | Estado`.
