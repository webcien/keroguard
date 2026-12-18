---
trigger: model_decision
description: Reglas estrictas para el módulo Rust WebAssembly en packages/core-wasm/ (alcance acotado a PoW y códec, sin threads/COOP, presupuesto <= 20 KB Brotli y vectores deterministas).
---

# Reglas de Dominio: Rust + WebAssembly (`packages/core-wasm/`)

## 1. Alcance estricto del módulo WASM
- `core-wasm` tiene **únicamente dos responsabilidades**:
  1. Resolver los dos perfiles de PoW aprobados:
     - `blake2b_k16`: `k` sub-desafíos independientes sobre BLAKE2b-256 (baja varianza).
     - `argon2id_lite`: Argon2id con parámetros ligeros (`m = 1–4 MiB, t = 1, p = 1`) donde **cada intento usa memoria fresca**.
  2. Codificar la traza de eventos cuantizados en formato binario compacto (**delta + varint**, destino `1–3 KB`).
- **PROHIBIDO en `core-wasm`:**
  - Implementar puntuación de riesgo, extracción de descriptores cinemáticos o decisiones de clasificación (eso vive en `packages/server-php`).
  - Incrustar claves secretas o calcular MACs de integridad del lado del cliente.
  - Reutilizar una tabla compartida común para todos los nonces fingiendo que es *memory-hard*.

## 2. Restricciones de WebAssembly para Hosting Compartido
- Compilar a **un único build MVP estándar (`wasm32-unknown-unknown`)** para v1 (sin doble build SIMD/MVP hasta demostrar con benchmarks una ganancia clara).
- **PROHIBIDO usar multihilo WASM (`rayon`, `atomics`, `SharedArrayBuffer`):** exige cabeceras `COOP`/`COEP` que rompen embeds de terceros en los sitios clientes.
- Evaluar y preferir **exportaciones FFI mínimas crudas** (`alloc`, `solve_blake2b`, `solve_argon2id`, `encode_events`, `free`) sin `wasm-bindgen` para evitar *glue* JS innecesario y cumplir el presupuesto de tamaño.
- En `pow_argon2.rs`, acotar estrictamente el uso de memoria lineal para no provocar *OOM* en dispositivos móviles de gama baja (`m <= 4 MiB`).

## 3. Perfil de compilación y presupuesto de tamaño
- `Cargo.toml` debe mantener en `[profile.release]`:
  - `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "debuginfo"`.
- Post-procesar siempre con `wasm-opt -Oz --converge` y generar artefactos `.wasm`, `.wasm.br` y `.wasm.gz` con hash de contenido en el nombre (`core.<8hex>.wasm`).
- **Presupuesto duro:** `core.<hash>.wasm.br ≤ 20 KB`. Cualquier PR que supere este límite debe optimizarse antes de continuar.

## 4. Calidad y paridad criptográfica
- Sin `unsafe` innecesario; todo bloque `unsafe` en la frontera FFI debe documentar sus invariantes de memoria (`// SAFETY: ...`).
- Pasar `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` y `cargo test`.
- Toda lógica de PoW y códec binario debe validarse contra los **vectores de prueba JSON compartidos** con `packages/server-php` (100% paridad bit a bit).
