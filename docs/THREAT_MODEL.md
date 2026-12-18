# Modelo de Amenazas de **KeroGuard** (v1.0 / Plan v2.0)

> **Estado:** Especificación Fase 0 (cerrada para arranque de Fase 1)  
> **Alcance:** Núcleo PHP 8.6 (`packages/server-php`), módulo Rust WASM (`packages/core-wasm`), SDK cliente (`packages/client-sdk`), conectores PHP 8.3+ (`packages/connectors`) y despliegue en hosting compartido Apache 2.4 / LiteSpeed.

---

## 1. Filosofía de Seguridad e Invariantes Fundamentales

KeroGuard sigue el **Principio de Kerckhoffs**: la seguridad del sistema **no** depende de ofuscar el código JavaScript ni el binario WebAssembly. Se asume que un atacante puede descompilar `core.<hash>.wasm`, inspeccionar todo el tráfico HTTP y leer el código fuente abierto del proyecto.

1. **El servidor es el único juez; el cliente es únicamente sensor y pagador.** Toda extracción de características, verificación de coherencia cruzada, puntuación en *log-odds* y emisión de veredictos ocurre en PHP 8.6.
2. **Cero oráculos en `/kg/verify`.** El navegador jamás recibe `deny`, `honeypot`, `riskScore` ni `reasons`. Solo recibe `{ status: "ready", token, exp }` (veredicto cifrado en PASETO `v4.local`) o `{ status: "step_up", ticket, mode }` con *jitter*.
3. **Orden barato → caro y anti-replay atómico.** Ningún atacante puede amplificar CPU ni saturar SQLite sin pagar antes el costo PoW y pasar validación de tamaño, `Origin` y MAC con clave.
4. **Aislamiento físico por tenant y sin APCu para estado de seguridad.** Cada dominio tiene su propio archivo SQLite WAL y claves derivadas por KDF; las claves maestras y `.sqlite` residen siempre fuera del webroot (`chmod 0600`).
5. **No discriminación por accesibilidad y privacidad por diseño.** Las señales compatibles con tecnologías de apoyo jamás bloquean en solitario; las subredes IP se **seudonimizan** con sal diaria rotativa y no existen cookies ni huellas entre sitios.

---

## 2. Activos Críticos y Fronteras de Confianza

| Activo | Ubicación | Impacto si se compromete | Control principal |
| :--- | :--- | :--- | :--- |
| **Clave maestra (`master.key`)** | Fuera de `public/` (`chmod 0600`, nunca en BD) | Falsificación de desafíos y tokens de todos los tenants | `random_bytes(32)`, rotación por `kid`, redacción en `__debugInfo()` |
| **Claves derivadas por tenant** | En memoria PHP durante la petición | Compromiso aislado a 1 solo tenant | `sodium_crypto_kdf_derive_from_key()` + separación de dominio por `site_id` |
| **Secrecía de `site_secret`** | Backend del sitio protegido + hash en `registry.sqlite` | Uso indebido de `/kg/siteverify` para ese sitio | Envío solo server-to-server por HTTPS (`Bearer`), nunca al navegador |
| **Estado anti-replay (`spent_challenges`, `spent_tokens`)** | `sqlite/kg_<site_id>.sqlite` (fuera de `public/`) | Reutilización de soluciones PoW o tokens | `INSERT` atómico con `PRIMARY KEY`, cascada `WAL → DELETE → flock`, cero APCu |
| **Llave administrativa (`admin_key`)** | Configuración servidor (fuera de `public/`) | Exposición de métricas internas en `/kg/health` | `Authorization: Bearer <admin_key>` en tiempo constante (`hash_equals`) |
| **Trazas cuantizadas del usuario** | Transitoria en RAM durante `/kg/verify` | Riesgo de privacidad si se persistieran | Descarte inmediato tras puntuar; sin teclas, texto ni coordenadas absolutas |

### Fronteras de confianza
- **Frontera A (Navegador ↔ Hub `/kg/challenge`, `/kg/verify`):** completamente hostil. Todo dato entrante se valida como no confiable (`≤ 16 KB`, JSON estricto, `Origin` vía `Uri\WhatWg\Url`).
- **Frontera B (Backend del sitio protegido ↔ Hub `/kg/siteverify`):** autenticada con `Authorization: Bearer <site_secret>` sobre HTTPS y timeout estricto (`1500 ms`).
- **Frontera C (Tenant A ↔ Tenant B en el Hub):** aislamiento estricto de claves (KDF), `allowedOrigins`, archivos SQLite y presión de tasa (defensa colectiva estrictamente `opt-in`).

---

## 3. Matriz de Amenazas y Mitigaciones Concretas

### 3.1 Scripts HTTP directos (`BOT_SCRIPT`)
- **Vector:** `curl`, Python (`requests`/`httpx`), Go o scrapers masivos que envían POST directo al formulario o intentan fabricar solicitudes a `/kg/verify`.
- **Mitigaciones:**
  1. `/kg/challenge` exige `siteId` y `Origin` permitido y devuelve un desafío firmado con **MAC BLAKE2b con clave** (`sodium_crypto_generichash`) y TTL corto (`\Time\Duration`).
  2. `/kg/verify` exige PoW válido (`blake2b_k16` o `argon2id_lite`) antes de escribir en SQLite o evaluar señales.
  3. Capa 1 sin JS: honeypots compatibles con autocompletado y lectores de pantalla (`aria-hidden="true"`, `tabindex="-1"`, `inert`, nombres no semánticos) + tiempo mínimo coherente de llenado.
  4. Salida temprana en `RiskPipeline` cuando `!$ctx->powValid`.

### 3.2 Automatización Headless y Stealth (`AUTOMATION_HEADLESS`)
- **Vector:** Playwright, Puppeteer con plugins *stealth*, Selenium, Chrome DevTools Protocol (CDP) y WebDriver BiDi.
- **Limitación documentada explícitamente:** Los eventos sintetizados vía CDP (`Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`) emiten `isTrusted === true` en el navegador. Por tanto, `isTrusted === false` solo se trata como señal fuerte contra inyección JavaScript en página, **nunca** como prueba suficiente frente a CDP.
- **Mitigaciones:**
  1. Pruebas de **coherencia cruzada en servidor** (imposibles de auditar desde el cliente): relación entre tiempo real servidor (`verify_ts - challenge_ts`), duración PoW y duración de traza; coherencia entre campos enviados y actividad de entrada; cuantización temporal de `pointermove` frente a frecuencias reales (60/120 Hz y eventos coalescidos).
  2. Presión adaptativa de PoW y respuesta opaca en `/kg/verify` (impide que el bot haga *binary search* sobre los umbrales del modelo).

### 3.3 Agentes de IA Autónomos e *In-Browser* (`AI_AGENT_CUA`)
- **Vector:** *Computer-Use Agents* (Claude Computer Use, OpenAI Operator), *Browser-Use*, Playwright MCP y extensiones LLM que toman control de una sesión humana real.
- **Mitigaciones:**
  1. Correlación acumulativa débil en modelo aditivo **log-odds** (nunca una sola heurística frágil).
  2. Detector de cambio de régimen **CUSUM** en servidor para detectar transiciones bruscas de comportamiento humano → agente *in-browser*.
  3. *Step-up* motor rotativo con **peso acotado** (honestamente documentado como piso de fricción frente a CUA genéricos, no como barrera infranqueable frente a *solvers* dedicados) y alternativa de costo accesible (PoW extendido 2–5 s) o autenticación fuerte opcional (WebAuthn / enlace mágico) en acciones críticas (`login`, `checkout`).

### 3.4 Granjas de Resolución Humana y *Token Relay*
- **Vector:** Un atacante captura un desafío del sitio víctima, lo reenvía a un trabajador humano o granja remota que resuelve el PoW/step-up, y reinyecta el token resultante en el formulario víctima.
- **Mitigaciones:**
  1. **TTL corto** en desafíos y tokens (`60–120 s`), reduciendo la ventana de retransmisión.
  2. **Consumo atómico de un solo uso** (`spent_challenges` y `spent_tokens`) que impide reutilizar un token en múltiples envíos.
  3. **Vinculación criptográfica en PASETO v4** a `site_id`, `origin_hash`, `action` y **`form_hash`** (y `form_schema_hash` en pre-verificación). Cambiar el contenido del formulario, el origen o la acción invalida el token en `/kg/siteverify`.

### 3.5 Proxies Residenciales y Botnets Distribuidas
- **Vector:** Tráfico automatizado rotando miles de direcciones IP residenciales legítimas para evadir listas negras por IP.
- **Mitigaciones:**
  1. **Piso de costo económico real (PoW):** `blake2b_k16` (baja varianza `CV = 0.25`) en operación normal y **`argon2id_lite`** (`1–4 MiB` memoria fresca por intento) activable bajo ataque sostenido o acciones críticas para neutralizar GPUs/ASICs.
  2. Evaluación de coherencia comportamental y *CUSUM* independiente de la reputación de IP.
  3. Defensa colectiva entre dominios del Hub estrictamente **`opt-in`** por tenant.

### 3.6 CGNAT, Redes Móviles y Oficinas Corporativas (Falsos Positivos)
- **Vector / Riesgo:** Decenas o miles de usuarios legítimos comparten la misma IPv4 pública (muy común en operadores móviles de LATAM y redes universitarias/corporativas). Un bloqueo duro por `/24` o `/32` causa denegación de servicio a usuarios humanos.
- **Mitigaciones:**
  1. Contadores deslizantes multigranulares: **IPv4 `/32` y `/24`**; **IPv6 `/64`, `/56` y `/48`**.
  2. Almacenamiento **seudonimizado** con sal diaria rotativa (`BLAKE2b(prefijo || sal_diaria)`).
  3. **Regla dura:** La presión de tasa **jamás bloquea por `/24`**; únicamente eleva de forma acotada (`clamp()`) la dificultad del PoW dentro de límites tolerables.

### 3.7 DoS al Hub en Hosting Compartido (CloudLinux LVE) y «Vecino Ruidoso»
- **Vector:** Inundación de peticiones contra `/kg/challenge` o `/kg/verify` de un sitio (`sitioA.com`) buscando agotar los 20–30 *Entry Processes* de CloudLinux LVE, los 128 MB de RAM o provocar `database is locked` en SQLite afectando a `tiendaB.mx`.
- **Mitigaciones:**
  1. `/kg/challenge` es **100% sin estado** (0 escrituras en disco).
  2. Orden estricto de validación **barato → caro** en `/kg/verify`:
     1) Límite de cuerpo `≤ 16 KB` + JSON válido →
     2) `siteId` existente + `Origin` permitido →
     3) MAC con clave + TTL →
     4) Verificación PoW (`< 0.2 ms` en `blake2b_k16`) →
     5) `INSERT` atómico en `spent_challenges` →
     6) Extracción y puntuación (`≤ 2 ms` p95, `≤ 8 MB` RAM).
  3. **1 archivo SQLite WAL por tenant** (`PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL;`), aislando escrituras por dominio.
  4. Recolección de basura probabilística (`~1%` de peticiones, `< 2 ms`), sin cron jobs obligatorios.
  5. Política `failOpen` / `failClosed` configurable por acción en conectores con timeout estricto de `1500 ms`.

### 3.8 Replay, TOCTOU y *Cross-Domain Token Swap*
- **Vector:** Envío concurrente del mismo `(cid, solutions)` o `kg_token` desde múltiples hilos, o uso de un token obtenido en `sitioA.com` contra `tiendaB.mx`.
- **Mitigaciones:**
  1. Prohibición total del patrón `SELECT` seguido de `INSERT` (TOCTOU): se ejecuta un único `INSERT INTO spent_challenges (site_id, cid, exp) VALUES (?, ?, ?)` con `PRIMARY KEY (site_id, cid)` (y análogo en `spent_tokens`). Una violación de unicidad (`SQLSTATE 23000`) se rechaza inmediatamente como *replay* (`409` / `valid: false`).
  2. **APCu jamás almacena estado anti-replay** (riesgo de pérdida por reinicio o aislamiento entre pools PHP-FPM/LSAPI). Cascada obligatoria: `SQLite WAL → SQLite DELETE → AtomicFileStore (flock + validación estricta de file_put_contents/fclose)`. Si fallan las tres, *fail-closed*.
  3. El `cid` se consume en el **primer intento** de `/kg/verify` (incluso si resulta en `step_up`); el paso de *step-up* recibe un `cid` nuevo encadenado.
  4. Claves derivadas por tenant (`KDF`) + verificación de `site_id` y `origin_hash` en el token PASETO v4 impiden el intercambio entre dominios.

### 3.9 Agentes Legítimos Firmados (`SIGNED_AGENT` — IETF Web Bot Auth)
- **Vector / Escenario:** Crawlers, asistentes autorizados o integraciones legítimas firmadas mediante *HTTP Message Signatures* (borrador IETF Web Bot Auth), así como atacantes intentando suplantar sus cabeceras `User-Agent` o firmas.
- **Mitigaciones:**
  1. Nunca confiar en `User-Agent` ni rangos IP no verificados para eximir tráfico.
  2. Verificar criptográficamente las firmas *HTTP Message Signatures* contra claves públicas explícitamente autorizadas por el administrador del tenant.
  3. Aplicar **política por acción** (`allow`, `require_human`, `deny`): por ejemplo, permitir `SIGNED_AGENT` en consultas/búsquedas y exigir verificación humana en `signup`, `login` o `checkout`.

### 3.10 Amenazas a la Accesibilidad y la Privacidad
- **Riesgo de exclusión (WCAG 2.2 AA):** Usuarios con NVDA, JAWS, VoiceOver, Voice Control, TalkBack, Switch Access, teclado puro o gestores de contraseñas exhiben clics centrados, ausencia de `pointerover`, llenado instantáneo o trayectorias sintéticas.
  - **Mitigación:** Ninguna señal compartida con tecnologías de apoyo bloquea en solitario; el modo accesible es un **camino de costo sin ventanas de tiempo** (PoW extendido 2–5 s anunciado por `aria-live="polite"`) que evita convertir la accesibilidad en un *bypass* trivial para bots.
- **Riesgo de privacidad (RGPD / ePrivacy / LFPDPPP):**
  - **Mitigación:** Cero cookies de rastreo, cero fingerprinting Canvas/WebGL/fuentes, lista cerrada de sondas necesarias (ePrivacy art. 5.3), **seudonimización** diaria de subredes IP, descarte inmediato de trazas (sin persistencia biométrica art. 9 RGPD), defensa colectiva `opt-in`, y Modo Monitor activado por defecto en sitios nuevos.

---

## 4. Límites Honestos y Fuera de Alcance

KeroGuard v2.0 **no pretende sustituir**:
- Controles de autenticación fuerte (MFA / Passkeys / WebAuthn) frente a robo de credenciales.
- Protecciones de capa L3/L4 contra ataques DDoS volumétricos de red (que deben mitigarse en proveedor/CDN/firewall perimetral).
- Prevención absoluta contra un humano real remunerado operando un navegador limpio en tiempo real sobre el formulario exacto del sitio (donde el objetivo es elevar el costo operativo y complementar con límites de negocio/antifraude).
