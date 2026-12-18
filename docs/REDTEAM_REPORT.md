# Informe de Red-Teaming Adversario y Calibración Estadística — **KeroGuard v2.0**

> **Fase:** Fase 5 (Red-Teaming y Calibración)  
> **Entorno verificado:** Laragon Apache `2.4.71` (`http://keroguard.test:8080`) + PHP `8.6.1` NTS (`server-php`) + Rust `1.99` WASM (`core.2a61b5c8.wasm`, 10.27 KB br) + SDK TS `7.1` (`sdk.12eda4b6.js`, 7.52 KB br combinado).  
> **Scripts reproducibles:** `tests/redteam/run-redteam.mjs`, `tests/redteam/calibrate.php` y `tests/redteam/playwright-cua-harness.mjs`.

---

## 1. Resultados de la Suite Adversaria en Vivo (`run-redteam.mjs`)

| # | Vector de Ataque | Resultado | Evidencia Medida |
| :---: | :--- | :---: | :--- |
| 1 | **Scripts HTTP directos** (`> 16 KB`, JSON inválido, `v=99`, `/kg/health` sin auth, PoW falso) | **BLOQUEADO (PASS)** | `>16KB=413`, `badJSON=400`, `v99=400`, `/kg/health=401`, `forgedPoW=403` (orden barato→caro sin tocar SQLite). |
| 2 | **Origin Spoofing y CORS Bypass** (`evil.example`, sufijo falso, `null`, `user:pass@`, `javascript:`) | **BLOQUEADO (PASS)** | 5/5 rechazados con `403` vía `Uri\WhatWg\Url`; **0** cabeceras `Access-Control-Allow-Origin: *` en `/kg/*`. |
| 3 | **Ataque de Replay Concurrente (10 hilos paralelos, mismo `cid`)** | **0 REPLAYS (PASS)** | Exactamente **1** ganador (`200`) y **9** rechazados (`409 challenge_spent`) vía `INSERT` atómico en SQLite WAL. |
| 4 | **Auditoría Cero Oráculos en `/kg/verify`** (traza maliciosa `isTrusted=false` + honeypot) | **0 FUGAS (PASS)** | Respuesta `200` contiene únicamente `{ v, status: "ready", token, exp }`; **0** campos filtrados (`verdict`, `class`, `riskScore`, `reasons`, `deny`, `honeypot`). |
| 5 | **Intercambio de Token Entre Dominios (Cross-Tenant Swap)** | **BLOQUEADO (PASS)** | Token de `kg_local_demo` enviado a `/kg/siteverify` con secreto de `kg_local_tenant_b` → `valid: false` (`invalid_token` por KDF + aserción implícita PASETO v4). |
| 6 | **Token Relay (`form_hash`) y Reutilización de Token (`jti`)** | **BLOQUEADO (PASS)** | Alterar campos del formulario → `form_hash_mismatch`; envío legítimo → `valid: true`; reenvío del mismo token → `token_spent`. |
| 7 | **Solver Automatizado Deliberado (Piso Real de Costo PoW)** | **MEDIDO (PASS)** | Incluso con un *solver* 100% automático del micro-reto motor, el atacante paga el piso completo `d=10` (29 ms) + `d=12` encadenado (43 ms) = **72 ms / 43,417 evaluaciones BLAKE2b** por envío (o perfil *memory-hard* `argon2id_lite` bajo ataque sostenido). |

---

## 2. Calibración Estadística por Subgrupo (IC Wilson 95%, `monitorMode = false`)

En lugar de un AUC sintético agregado, se reportan tasas reales **por subgrupo** con intervalos de confianza de Wilson al 95% (`n = 100` por cohorte, ejecutado con `tests/redteam/calibrate.php`):

| Cohorte / Subgrupo | Allow (%) | Step-Up (%) [IC 95%] | Bloqueado / Honeypot (%) [IC 95%] | Riesgo Medio |
| :--- | :---: | :---: | :---: | :---: |
| **`human_desktop_pointer`** | **100.0%** | 0.0% `[0.0, 3.7]` | **0.0%** `[0.0, 3.7]` | `0.161` |
| **`human_touch_mobile`** | **100.0%** | 0.0% `[0.0, 3.7]` | **0.0%** `[0.0, 3.7]` | `0.161` |
| **`human_keyboard_at`** *(NVDA/JAWS/VoiceOver/Switch)* | **100.0%** | 0.0% `[0.0, 3.7]` | **0.0%** `[0.0, 3.7]` | `0.187` |
| **`human_autofill_pm`** *(Gestores de contraseñas)* | **100.0%** | 0.0% `[0.0, 3.7]` | **0.0%** `[0.0, 3.7]` | `0.187` |
| **`adversary_bot_script`** *(Sin PoW válido)* | 0.0% | 0.0% `[0.0, 3.7]` | **100.0%** `[96.3, 100.0]` | `1.000` |
| **`adversary_headless_js`** *(Inyección JS + cadencia uniforme)* | 0.0% | 0.0% `[0.0, 3.7]` | **100.0%** `[96.3, 100.0]` | `0.913` |
| **`adversary_cua_cusum`** *(Toma de control *in-browser* CUSUM)* | 0.0% | 0.0% `[0.0, 3.7]` | **100.0%** `[96.3, 100.0]` | `0.832` |

### Criterios de aceptación verificados
- **0 fugas de veredicto/oráculo** en `/kg/verify`.
- **0 bloqueos** en sesiones de tecnologías de apoyo (`human_keyboard_at`) y gestores de contraseñas (`human_autofill_pm`).
- **Limitación honesta documentada:** Las pruebas con navegadores reales *stealth* (Playwright MCP / Puppeteer-stealth) y agentes CUA comerciales con llaves LLM externas se ejecutan mediante `tests/redteam/playwright-cua-harness.mjs` en el entorno de *staging* con Playwright instalado; ante agentes CDP puros que emiten `isTrusted === true`, KeroGuard se apoya en el piso económico PoW (`blake2b_k16` / `argon2id_lite`), coherencia temporal/frecuencia, CUSUM y políticas de negocio/WebAuthn para acciones críticas.
