---
name: security-audit-change
description: >-
  Adversarial security, cryptography, anti-replay, multi-tenant isolation, and
  privacy audit workflow for KeroGuard. Use before finalizing any change touching
  cryptography, HTTP endpoints, CORS, storage, risk scoring, tokens, or .htaccess.
---

# Workflow: Auditoría de Seguridad y Privacidad (`/security-audit-change`)

Revisa cada punto como un auditor adversario. Cualquier fallo en los ítems marcados como **[BLOQUEANTE]** debe corregirse antes de entregar el código.

## 1. Integridad del Protocolo y Cero Oráculos
- [ ] **[BLOQUEANTE]** `/kg/verify` NO devuelve `deny`, `honeypot`, `riskScore` ni `reasons` al cliente; solo `ready` (token opaco `v4.local`) o `step_up` con *jitter*.
- [ ] **[BLOQUEANTE]** `/kg/challenge` es 100% sin estado (cero escrituras en SQLite) y firma el desafío con **MAC con clave** (`sodium_crypto_generichash($msg, $key)`), nunca un hash sin clave.
- [ ] **[BLOQUEANTE]** El orden de validación en `/kg/verify` es estrictamente: `tamaño <= 16 KB` → `JSON válido` → `siteId + Origin` → `MAC + TTL` → `PoW` → `INSERT atómico` → `scoring`.
- [ ] **[BLOQUEANTE]** `cid` se consume en el primer intento de `/kg/verify` (incluso si resulta en `step_up` o riesgo alto); un `step_up` genera un `cid` nuevo encadenado.

## 2. Anti-Replay, Almacenamiento y Aislamiento Multi-Tenant
- [ ] **[BLOQUEANTE]** El anti-replay usa un único `INSERT` atómico por `PRIMARY KEY (site_id, cid)` / `(site_id, jti)`; no existe patrón `SELECT` seguido de `INSERT` (TOCTOU).
- [ ] **[BLOQUEANTE]** APCu NO se utiliza para `spent_challenges` ni `spent_tokens`.
- [ ] **[BLOQUEANTE]** En `AtomicFileStore`, se validan explícitamente los retornos booleanos de `file_put_contents()` y `fclose()`.
- [ ] **[BLOQUEANTE]** Cada tenant escribe su estado caliente en su propio archivo SQLite (`sqlite/<site_id>.sqlite`) y usa claves derivadas mediante `sodium_crypto_kdf_derive_from_key()`.
- [ ] **[BLOQUEANTE]** Claves maestras y bases SQLite residen fuera de `public_html`; los secretos no aparecen en logs, excepciones ni `__debugInfo()`.
- [ ] **[BLOQUEANTE]** `/kg/health` exige llave admin (`Authorization: Bearer`).

## 3. Criptografía, PoW y Vinculación de Tokens
- [ ] **[BLOQUEANTE]** Los tokens cumplen **PASETO v4** (`v4.local` / `v4.public`), incluyen versión `v: 1` y `kid`, y vinculan `site_id`, `origin_hash`, `action` y `form_hash`.
- [ ] **[BLOQUEANTE]** Ningún PoW reutiliza una tabla compartida entre nonces simulando ser *memory-hard*.
- [ ] **[BLOQUEANTE]** El cliente NO calcula características cinemáticas ni sella telemetría con claves embebidas.
- [ ] **[BLOQUEANTE]** `CorsGuard` valida `Origin` con `Uri\WhatWg\Url`, nunca emite `Access-Control-Allow-Origin: *` en endpoints dinámicos y siempre emite `Vary: Origin`.

## 4. Privacidad, CGNAT y No-Discriminación
- [ ] El *rate-limiting* usa granularidad múltiple compatible con CGNAT (`/32`+`/24`, `/64`+`/56`+`/48`) y **solo sube dificultad PoW** (nunca bloquea duro por `/24`).
- [ ] La defensa colectiva entre dominios es `opt-in` por tenant.
- [ ] La telemetría del cliente NO contiene teclas (`key`/`code`), texto de formularios, coordenadas absolutas de pantalla ni huellas estables entre sitios.
- [ ] Toda documentación/código usa el término **seudonimización** (no anonimización) para hashes de subred con sal diaria.
- [ ] Ninguna señal compartida con tecnologías de apoyo bloquea en solitario.

## 5. Salida de la Auditoría
Resume los hallazgos en una tabla breve (`Ítem | Estado | Acción tomada`) indicando si queda algún riesgo abierto.
