# KeroGuard — Identidad Visual, Sistema de Marca y Tono de Voz

> **Dominio oficial:** `https://keroguard.com`  
> **Repositorio:** `https://github.com/webcien/keroguard`  
> **Tagline (EN — Canonical):** *Stop bots and AI agents. Never punish humans.*  
> **Tagline (ES):** *Frena bots y agentes de IA. Nunca castigues a los humanos.*

---

## 1. Esencia de Marca

**KeroGuard** toma su raíz del **Principio de Kerckhoffs** (la seguridad real no depende de ocultar cajas negras, sino de criptografía auditada y claves protegidas) combinado con **Guard** (defensa web clara y directa).

- **Arquetipo:** El Ingeniero Guardián (sobrio, transparente, preciso, inclusivo).
- **Promesa central:** Control de acceso web 100% autoalojado, accesible (WCAG 2.2 AA) y respetuoso con la privacidad, que funciona donde realmente vive la web (hostings compartidos Apache/LiteSpeed + PHP 8.6 y sitios WordPress/Laravel PHP 8.3+).

---

## 2. Logotipo y Símbolo (*The Kerckhoffs Arch*)

El isotipo de KeroGuard ([assets/logo-mark.svg](./assets/logo-mark.svg)) combina tres significados en una geometría minimalista de alta legibilidad desde `16×16 px` (favicon) hasta pantallas grandes:
1. **Escudo hexagonal arquitectónico:** defensa criptográfica (`libsodium`, PASETO v4, PoW WASM).
2. **Arco/puerta abierta interior:** paso fluido y accesibilidad universal (WCAG 2.2 AA) tanto para humanos como para agentes firmados (*IETF Web Bot Auth*).
3. **Núcleo prismático en «K»:** claridad y auditabilidad (`reason codes`, cero cajas negras).

### Archivos vectoriales incluidos
- [assets/logo.svg](./assets/logo.svg): logotipo horizontal principal (símbolo + wordmark para fondos oscuros).
- [assets/logo-light.svg](./assets/logo-light.svg): logotipo horizontal para fondos claros / documentación impresa.
- [assets/logo-mark.svg](./assets/logo-mark.svg): isotipo independiente (avatares GitHub, WordPress.org, apps).
- [assets/favicon.svg](./assets/favicon.svg): favicon vectorial optimizado.

---

## 3. Paleta Cromática (Contraste WCAG 2.2 AA / AAA Verificado)

| Token | Hex | Uso principal | Contraste sobre `#070B12` |
| :--- | :--- | :--- | :---: |
| **Obsidian Base** | `#070B12` | Fondo principal oscuro | — |
| **Deep Slate** | `#0E1525` | Superficies elevadas / tarjetas | — |
| **Steel Border** | `#24324D` | Divisores sutiles y bordes | — |
| **Kero Emerald** | `#10B981` | Color primario de marca, estado *Verified*, CTAs | `8.4 : 1` (AAA) |
| **Emerald Mint** | `#6EE7B7` | Texto de acento y métricas clave en modo oscuro | `13.2 : 1` (AAA) |
| **Crypto Cyan** | `#38BDF8` | Acento técnico (Rust WASM, PASETO v4, Ed25519) | `9.8 : 1` (AAA) |
| **Monitor Amber** | `#F59E0B` | Acento para Modo Monitor / Sombra y *Step-Up* | `9.9 : 1` (AAA) |
| **Pure Ink (Texto)** | `#F8FAFC` | Títulos y texto principal en modo oscuro | `18.6 : 1` (AAA) |
| **Muted Slate** | `#CBD5E1` | Texto secundario legible | `13.4 : 1` (AAA) |

---

## 4. Tipografía

- **Display / Titulares:** `Space Grotesk` (700/600, tracking `-0.03em`) — técnica, arquitectónica y moderna.
- **Cuerpo / UI:** `Inter` (400/500/600) — máxima legibilidad en pantallas y tecnologías de apoyo.
- **Código / Métricas / Protocolo:** `JetBrains Mono` (400/500) — precisión para cifras reales (`10.3 KB`, `0.031 ms`, `/kg/verify`).

---

## 5. Tono de Voz de Marca

| Somos | NO somos |
| :--- | :--- |
| **Honestos y verificables:** citamos cifras medidas reales (`10.3 KB WASM`, `0.031 ms p95`, `0 violaciones axe-core`) y documentamos límites honestos (ej. CDP vs `isTrusted`). | **Exagerados ni «humo IA»:** jamás prometemos «seguridad militar 100% impenetrable con IA cuántica». |
| **Directos y respetuosos:** hablamos a agencias, admins de cPanel y desarrolladores sin jerga innecesaria ni condescendencia. | **Alarmistas:** no vendemos miedo; ofrecemos control, privacidad y tranquilidad operativa. |
| **Inclusivos por principio:** la accesibilidad WCAG 2.2 AA y el respeto a CGNAT/privacidad no son «extras», son parte central de cómo hablamos del producto. | **Punitivos:** hablamos de «verificar y proteger con transparencia», no de «castigar o interrogar al visitante». |

### Ejemplos de Copy Oficial
- **EN:** *"Self-hosted human & agent verification built for Apache, LiteSpeed, and PHP 8.6. Zero third-party tracking. Zero visual puzzles."*
- **ES:** *"Verificación autoalojada de humanos y agentes diseñada para Apache, LiteSpeed y PHP 8.6. Cero rastreo de terceros. Cero acertijos visuales."*
