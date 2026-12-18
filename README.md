# KeroGuard `v1.0.0`

> **Web:** https://keroguard.com · **Repositorio:** https://github.com/webcien/keroguard

Sistema **100% autoalojado**, accesible (**WCAG 2.2 AA**) y sin llamadas a terceros para distinguir humanos, agentes legítimos firmados (**IETF Web Bot Auth**), bots, automatización *headless* y agentes de IA (*CUA*) en **hostings compartidos Apache 2.4 / LiteSpeed + PHP 8.6**.

## Características principales
- **Servidor como único juez (`packages/server-php/`, PHP ≥ 8.6):** 0 dependencias externas en runtime, modelo explicable aditivo en *log-odds* (`|>` + PFA `?` + `clamp()` + `\Time\Duration` + `#[\NoDiscard]`), `reason codes`, **PASETO v4** (`v4.local` y `v4.public`/JWKS Ed25519), **SQLite WAL aislado por tenant** (con fallback DELETE y `AtomicFileStore` `flock()`), rate-limiting multigranular compatible con CGNAT y **Modo Monitor** por defecto.
- **Módulo WASM minimalista (`packages/core-wasm/`, Rust → `wasm32-unknown-unknown`):** `≤ 20 KB` Brotli (**10.27 KB** medido), monohilo en Blob Web Worker (sin `SharedArrayBuffer` ni `COOP`/`COEP`), PoW `blake2b_k16` y `argon2id_lite` (*memory-hard* real) + códec binario delta+varint (`1–3 KB`).
- **SDK y Widget `<kero-guard>` (`packages/client-sdk/`, TS 7.x → ES2022 + ES2026 feature detection):** `≤ 10 KB` Brotli combinado (**7.52 KB** medido), 0 dependencias en runtime, Shadow DOM claro/oscuro, `i18n` (`es`/`en`/`pt`), Camino de Costo Accesible sin ventanas temporales, micro-retos de un solo puntero sin arrastre (**WCAG 2.5.7**) y ruta visible de recuperación.
- **Conectores PHP 8.3+ (`packages/connectors/`):** cliente HTTP + verificador offline `v4.public` (`php-client`), **Plugin de WordPress** (Login, Comentarios, Contact Form 7), **Middleware Laravel/PSR-15**, y ejemplos sin dependencias en Node.js y Python.

## Documentación
- [Plan de Desarrollo v2.0](./PLAN_DESARROLLO_KEROGUARD.md)
- [Modelo de Amenazas](./docs/THREAT_MODEL.md) · [Protocolo v1](./docs/PROTOCOL_V1.md)
- [Informe de Red-Teaming y Calibración](./docs/REDTEAM_REPORT.md) · [Auditoría Criptográfica v1.0.0](./docs/CRYPTO_AUDIT_CHECKLIST.md)
- [Plantilla Legal RGPD / ePrivacy / LFPDPPP (DPIA)](./docs/PRIVACY_DPIA_TEMPLATE.md)
- [Guías de Despliegue (cPanel, Plesk, DirectAdmin, WordPress)](./docs/DEPLOYMENT_GUIDES.md)
- [Protocolo Manual de Accesibilidad AT](./tests/accessibility/AT_MANUAL_PROTOCOL.md)

## Generar artefactos de lanzamiento (`v1.0.0`)
```bash
node scripts/build-wasm.mjs
node scripts/build-sdk.mjs
node scripts/build-release.mjs
```
Los ZIPs oficiales (`keroguard-shared-hosting-v1.0.0.zip` y `keroguard-wordpress-v1.0.0.zip`) + `release-checksums-sha256.txt` se generan en `deploy/shared-hosting-bundle/dist/`.
