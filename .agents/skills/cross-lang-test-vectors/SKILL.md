---
name: cross-lang-test-vectors
description: >-
  Procedure to create, update, and verify deterministic JSON test vectors shared
  between Rust (core-wasm), TypeScript (client-sdk), and PHP 8.6 (server-php).
  Use whenever modifying PoW algorithms, the delta+varint event codec, PASETO v4
  tokens, Challenge MACs, or form_hash computation.
---

# Workflow: Vectores de Prueba Cruzados Rust ↔ TS ↔ PHP (`/cross-lang-test-vectors`)

Cualquier cambio en algoritmos binarios o criptográficos DEBE demostrar paridad bit a bit entre los lenguajes involucrados.

## Paso 1: Ubicar o Crear los Vectores Compartidos
Guarda todos los vectores deterministas en `tests/vectors/`:
- `tests/vectors/pow_blake2b_k16.json` (entradas `salt`, `cid`, `k`, `d`, `solutions` válidas e inválidas, casos límite de bits).
- `tests/vectors/pow_argon2id_lite.json` (entradas `salt`, `cid`, `m_kib`, `t`, `d`, `nonce`, hash esperado).
- `tests/vectors/event_codec_v1.json` (trazas de eventos cuantizados → bytes delta+varint exactos → salida decodificada en PHP 8.6).
- `tests/vectors/paseto_v4_and_mac.json` (claves de prueba fijas, `challenge_mac`, `v4.local`, `v4.public`, `form_hash` canónico).

## Paso 2: Reglas de Diseño de Vectores
1. Usa **semillas y claves de prueba deterministas** (marcadas explícitamente como `TEST_ONLY_DO_NOT_USE_IN_PROD`).
2. Incluye siempre para cada algoritmo:
   - Casos válidos nominales (mínimo 10).
   - Casos límite (payload vacío, valores máximos de `varint`, `d` mínimo/máximo, saltos `Δt = 0` y `Δt > 65535`, unicode en `form_hash`).
   - Casos negativos manipulados (1 bit alterado en MAC, solución fuera de orden, `nonce` duplicado, `origin` distinto, TTL expirado, payload truncado).

## Paso 3: Ejecutar Paridad en Todos los Runtimes
1. **Rust (`packages/core-wasm`):** ejecuta `cargo test` verificando que el solver y el códec producen/validan exactamente los bytes esperados de `tests/vectors/*.json`.
2. **TypeScript (`packages/client-sdk`):** ejecuta la suite de Vitest verificando `form_hash`, fallback Base64 (ES2026 y ES2022) y puente WASM contra los mismos JSON.
3. **PHP 8.6 (`packages/server-php`):** ejecuta `PHPUnit` verificando `PowVerifier`, `TraceDecoder`, `ChallengeMac` y `PasetoV4` contra exactamente los mismos archivos JSON.
4. **Conectores PHP 8.3+ (`packages/connectors/php-client`):** si se tocó `v4.public` o `form_hash`, valida también en la suite de conectores.

## Paso 4: Criterio de Éxito
- **100% de vectores en verde** en todos los lenguajes implicados. Prohibido duplicar constantes o «ajustar» un test en un lenguaje sin actualizar la especificación (`docs/PROTOCOL_V1.md`) y los demás lenguajes.
