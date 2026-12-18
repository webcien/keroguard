# Plan Detallado de Desarrollo de Software: **KeroGuard** (v2.0)
## Sistema Alternativo a reCAPTCHA para Detección de Humanos, Bots, Automatización y Agentes de IA en Hostings Compartidos (Apache/LiteSpeed + PHP 8.6)

> **Versión del plan:** 2.0 (revisada tras auditoría técnica y de seguridad)  
> **Fecha de elaboración:** Diciembre de 2026  
> **Stack objetivo:**  
> - **Núcleo del Servidor / Hub (`server-php`):** **PHP 8.6+** (Apache / LiteSpeed en Hosting Compartido)  
> - **Conectores Clientes (WordPress, Laravel, PHP Vanilla):** **PHP 8.3+** (cliente HTTP delgado hacia el Hub o verificación local)  
> - **Módulo de Costo en Cliente (`core-wasm`):** **Rust → WebAssembly (`wasm32-unknown-unknown`)**  
> - **SDK y Widget (`client-sdk`):** **TypeScript 7.0** (type-checking nativo Go) compilado a **ES2022 + detección de características ES2026**  
> - **Persistencia Resiliente:** **SQLite 3 WAL por tenant** → SQLite DELETE → Archivos atómicos (`flock`), con APCu solo como caché de lectura  
> **Despliegue:** Soporta **instalación independiente por dominio**, **Núcleo Compartido (cPanel/Plesk)** y **Hub Centralizado Multi-Dominio / Multi-Tenant**  
> **Licencia sugerida:** MIT / Apache-2.0 (100% autoalojado, sin llamadas a terceros, sin cookies de rastreo entre sitios)

---

## 1. Resumen Ejecutivo y Propuesta de Valor

### 1.1 El problema en 2026: por qué los CAPTCHA tradicionales han fracasado
Durante más de una década, soluciones como Google reCAPTCHA se basaron en acertijos visuales («selecciona los semáforos») y rastreo masivo entre sitios. En **2026**, ese enfoque presenta cuatro fracturas críticas:

1. **Los agentes de IA (*Computer-Use Agents*, CUA) resuelven acertijos visuales con facilidad:** Modelos multimodales y frameworks como *Claude Computer Use*, *OpenAI Operator*, *Browser-Use* o navegadores controlados vía *Playwright MCP* y *WebDriver BiDi* operan sobre navegadores reales y superan cuadrículas visuales mejor que muchos humanos.
2. **Privacidad y cumplimiento normativo (RGPD / ePrivacy / LFPDPPP):** Enviar IPs, telemetría y perfiles de visitantes a servidores de terceros genera fricción legal, banners de consentimiento obligatorios y dependencia de APIs externas.
3. **Barreras de accesibilidad:** Los rompecabezas visuales y de audio distorsionado excluyen sistemáticamente a personas con discapacidades visuales, motoras o cognitivas, incumpliendo **WCAG 2.2 Nivel AA**.
4. **Brecha en hostings compartidos:** Muchas alternativas modernas autoalojadas requieren Docker, demonios Node.js/Rust persistentes o Redis, quedando fuera del alcance de sitios alojados en **hostings compartidos Apache/LiteSpeed + PHP**.

### 1.2 Principios arquitectónicos de **KeroGuard v2.0**
KeroGuard es una solución autoalojada, sin dependencias externas en tiempo de ejecución y diseñada bajo cinco principios de ingeniería de seguridad:

1. **El cliente es un sensor y un pagador; el servidor es el único juez.** El navegador recolecta una traza cuantizada de eventos (sin texto ni PII) y paga un costo computacional (PoW). **Toda** la extracción de características, la validación de coherencia cruzada, la puntuación y la decisión ocurren en **PHP 8.6** en el servidor. El cliente **nunca** conoce su puntuación ni el veredicto real.
2. **Núcleo en PHP 8.6 moderno + conectores en PHP 8.3+.** El Hub y el motor central aprovechan PHP 8.6 al máximo, mientras que los conectores ligeros (plugin de WordPress, middleware y cliente `/kg/siteverify`) requieren **PHP 8.3+**, permitiendo proteger instalaciones reales de WordPress sin comprometer el rendimiento ni la modernidad del núcleo.
3. **Clasificación transparente y políticas por acción (incluyendo agentes legítimos).** KeroGuard clasifica cada envío en cinco categorías con **`reason codes`** auditables y permite definir políticas por acción (`login`, `signup`, `comment`, `checkout`), incluyendo el soporte para **agentes legítimos firmados** mediante **IETF Web Bot Auth**:

| Clasificación | Descripción | Estrategia de detección / trato |
| :--- | :--- | :--- |
| **`HUMAN`** | Visitante humano real (escritorio, móvil o tecnología de apoyo) | Coherencia temporal y estructural + PoW pagado + ausencia de anomalías deterministas. |
| **`SIGNED_AGENT`** | Agente automatizado legítimo firmado criptográficamente (**IETF Web Bot Auth**) | Verificación de *HTTP Message Signatures* → política configurable por acción (`allow`, `require_human`, `deny`). |
| **`BOT_SCRIPT`** | Scripts HTTP directos (`curl`, Python, Go, scrapers sin navegador) | Ausencia de PoW válido, fallos de MAC/TTL, violación de tiempo mínimo de llenado, honeypots compatibles con autocompletado. |
| **`AUTOMATION_HEADLESS`** | Automatización clásica o *stealth* (Playwright, Puppeteer, Selenium, CDP, WebDriver BiDi) | Pruebas de coherencia cruzada en servidor (duración real vs traza vs campos llenados), `isTrusted === false` (para inyección JS), perfiles deterministas y presión de tasa. |
| **`AI_AGENT_CUA`** | Agentes de IA autónomos o *in-browser* (*Computer-Use*, *Browser-Use*, extensiones LLM) | Correlación débil y acumulativa de múltiples señales en servidor (cambio de régimen *CUSUM* en toma de control *in-browser*, coherencia de coalescencia 60/120 Hz, forma temporal de sesión, más *step-up* motor rotativo con peso acotado). |

4. **El costo computacional es el plan B universal (Accesibilidad real WCAG 2.2 AA).** Ninguna señal compartida con tecnologías de apoyo (lectores de pantalla, control por voz, autocompletado, gestores de contraseñas) bloquea por sí sola. Si un usuario no aporta señales de ratón o cae en zona gris, dispone siempre de un **camino de costo accesible sin límites temporales** (PoW extendido anunciado con ARIA) o verificación alternativa para acciones críticas.
5. **Seguridad bajo el principio de Kerckhoffs y estándares auditados.** La seguridad no depende de ocultar el WASM ni de inventar formatos criptográficos propios: se adopta **PASETO v4** (`libsodium`), **MAC con clave**, **consumo atómico en SQLite** y **calibración con datos reales en Modo Monitor**.

---

## 2. Investigación Tecnológica y Decisiones de Stack (Diciembre 2026)

### 2.1 PHP 8.6 (`php.net/releases/8.6/es.php`) para el Núcleo y PHP 8.3+ para Conectores
**PHP 8.6.0** (lanzado el **19 de noviembre de 2026**) constituye la base del núcleo del servidor (`server-php`), combinando sus novedades con las incorporadas en PHP 8.4/8.5:

| Característica | Versión | Aplicación justificada en KeroGuard |
| :--- | :---: | :--- |
| **Aplicación Parcial de Funciones (PFA)** (`fn(?, $arg)`) + **Operador Pipe (`\|>`)** | PHP 8.6 / 8.5 | Composición limpia del motor de puntuación explicable en *log-odds* (`$ctx \|> evaluateSignals(?) \|> sumLogOdds(?) \|> clamp(?, ...)`). |
| **Nueva clase `\Time\Duration`** | PHP 8.6 | Representación tipada e inmutable de TTLs, ventanas de *rate-limit* y duraciones medidas, eliminando confusiones entre segundos y milisegundos. |
| **Función nativa `clamp($val, min: ..., max: ...)`** | PHP 8.6 | Acotamiento nativo de probabilidades, dificultades adaptativas de PoW y pesos de señal. |
| **Valores por defecto en propiedades `readonly`** | PHP 8.6 | DTOs de configuración (`PolicyConfig`, `ActionPolicy`, `SiteConfig`) inmutables, concisos y seguros. |
| **Atributo `#[\Override]` en constantes y `__debugInfo()` en Enums** | PHP 8.6 | Validación en compilación de constantes de protocolo y redacción automática de secretos en trazas de depuración. |
| **Endurecimiento de sesiones y streams estrictos** | PHP 8.6 | `session.use_strict_mode=1`, `httponly=1`, `SameSite=Lax` por defecto; `file_put_contents()` y `fclose()` reportan `false` de forma fiable al fallar escrituras en disco (esencial para el fallback `AtomicFileStore`); diagnósticos precisos en `json_decode()`. |
| **Extensión nativa `URI` (`Uri\WhatWg\Url`)** | PHP 8.5 | Normalización y validación estricta de `Origin`/`Referer` sin expresiones regulares frágiles. |
| **Atributo `#[\NoDiscard]` y `clone with`** | PHP 8.5 | Aviso en tiempo de ejecución si se ignora el retorno de `verify()`, complementado con API explícita `assertAllowed()` (excepción tipada) para garantizar que el integrador actúe sobre el dictamen. |
| **Extensión `sodium` (`libsodium`) + `Random\Randomizer`** | Core PHP 8.x | Primitivas en tiempo constante: `sodium_crypto_generichash` (BLAKE2b con clave y PoW), `sodium_crypto_pwhash` (Argon2id), `sodium_crypto_kdf_derive_from_key` (claves por tenant), y primitivas base de **PASETO v4** (`XChaCha20-Poly1305` y `Ed25519`). |

**Estrategia de compatibilidad práctica:**
- **Núcleo (`server-php` / Hub):** exige **PHP ≥ 8.6** (`ext-sodium`, `ext-json`, `ext-pdo_sqlite` recomendada).
- **Conectores clientes (`packages/connectors/*` — WordPress, Laravel, PHP Vanilla):** escritos para **PHP ≥ 8.3** (con soporte de seguridad oficial hasta el 31 de diciembre de 2027), dado que solo realizan llamadas HTTP firmadas a `/kg/siteverify` o verificación pública `v4.public`. Así, un sitio WordPress en PHP 8.3/8.4/8.5 puede conectarse sin problema al Hub en PHP 8.6.
- **Script de diagnóstico (`setup-check.php`):** escrito en sintaxis PHP básica compatible hacia atrás para detectar entornos `< 8.6` sin disparar un *Parse Error*, probar bloqueos de archivo entre procesos y bloquearse mediante un archivo `.lock` tras su uso.

### 2.2 TypeScript 7.0 (`typescriptlang.org`) y JavaScript (ES2022 + Feature Detection ES2026)
- **TypeScript 7.0 (port nativo en Go, julio 2026):** Se utiliza para **verificación de tipos ultrarrápida (`tsc --noEmit`)** con `strict: true`, `types: []` y `erasableSyntaxOnly: true` (dejando la transpilación y empaquetado al *bundler* —Vite/Rolldown— dado que TS 7.0 se lanzó enfocado en CLI/LSP sin API programática JS).
- **Target de salida ES2022 + detección de características (*feature detection*) para ES2026:** Aunque **ECMAScript 2026** (aprobado el 30 de junio de 2026) aporta `Uint8Array.prototype.toBase64()/fromBase64()/toHex()/fromHex()`, `Math.sumPrecise()`, `Map.prototype.getOrInsert()`, `Array.fromAsync()`, `Iterator.concat()`, `Error.isError()` y `JSON.rawJSON()`, el soporte en navegadores reales (en especial Safari/iOS no actualizados) es todavía gradual en diciembre de 2026. Por ello:
  - El SDK se compila con **`target: "es2022"`** para máxima compatibilidad en navegadores de visitantes reales.
  - Se aprovechan las APIs de **ES2026** donde realmente aportan valor (como `Uint8Array.prototype.toBase64()` / `fromBase64()` para el puente binario con WASM) mediante **detección explícita de características** (`typeof Uint8Array.prototype.toBase64 === 'function'`), con fallback compacto de < 400 bytes.

### 2.3 Rust + WebAssembly (`wasm32-unknown-unknown`) enfocado y ligero
Al trasladar la extracción de características y la puntuación al servidor PHP 8.6, el módulo **Rust WASM** se vuelve más pequeño, auditable y rápido de mantener:
- **Responsabilidad única:** ejecutar el **PoW de doble perfil** (BLAKE2b `k` sub-desafíos y Argon2id ligero) y la **codificación binaria delta+varint** de la traza de eventos.
- **Un solo build MVP estándar para v1:** Se evita la complejidad de mantener doble build SIMD128/MVP en CI hasta medir con benchmarks si SIMD aporta ganancia real apreciable en los algoritmos seleccionados.
- **Sin `wasm-bindgen` en el núcleo crítico (evaluación en Fase 0):** Exportar unas pocas funciones FFI crudas (`alloc`, `solve_blake2b`, `solve_argon2id`, `free`) elimina el *glue JS* innecesario, reduciendo el binario objetivo a **≤ 20 KB en Brotli** y el SDK JS a **≤ 10 KB en Brotli**.
- **Monohilo dentro de Web Worker (sin `SharedArrayBuffer`):** No requiere cabeceras `COOP`/`COEP`, garantizando 100% compatibilidad con sitios en hosting compartido que incrustan iframes o pasarelas de pago de terceros.

### 2.4 Comparativa competitiva objetiva (Diciembre 2026)

| Criterio | Google reCAPTCHA | Cloudflare Turnstile | ALTCHA (OSS) | Cap.js | **KeroGuard v2.0** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **100% Autoalojado (sin llamadas a terceros)** | No (SaaS) | No (SaaS) | Sí (librería PHP ≥ 8.1 / Sentinel) | Sí (contenedor / servidor Node) | **Sí (nativo PHP 8.6, 0 deps runtime)** |
| **Funciona en Hosting Compartido Apache/LiteSpeed** | N/A | N/A | Sí | No (requiere runtime JS/Docker) | **Sí (drop-in ZIP/Composer + Hub)** |
| **PoW con baja varianza o *memory-hard*** | Propietario | Propietario | Sí (SHA / PBKDF2 / Argon2 / scrypt) | Sí (`k` sub-desafíos) | **Sí (`k` sub-desafíos BLAKE2b + perfil Argon2id)** |
| **Evidencia de comportamiento evaluada en servidor** | Sí (SaaS cerrado) | Sí (SaaS cerrado) | Solo en Sentinel comercial | Parcial | **Sí (open-source, explicable con *reason codes*)** |
| **Soporte IETF Web Bot Auth (agentes firmados)** | N/A | En ecosistema CF | No | No | **Sí (política configurable por acción)** |
| **Modo Hub Multi-Dominio + SQLite aislado** | N/A | N/A | Limitado | Sí | **Sí (SQLite por tenant + PASETO v4)** |
| **Accesibilidad WCAG 2.2 AA (sin acertijos visuales)** | Baja | Alta | Alta | Alta | **Alta (camino de costo sin tiempo + pruebas AT)** |

---

## 3. Arquitectura del Sistema (Servidor como Juez, Cliente como Sensor y Pagador)

### 3.1 Vista general de componentes

```mermaid
flowchart LR
    subgraph Client["Navegador del Visitante"]
        UI["Formulario Web + Web Component<br/>(&lt;kero-guard&gt; Shadow DOM + i18n)"]
        SDK["SDK TS 7.0 -> ES2022/2026<br/>(Recolector Cuantizado + form_hash)"]
        Worker["Blob Web Worker Dedicado<br/>(Same-Origin o Hub CORS)"]
        WASM["Módulo Rust WASM (&le; 20 KB br)<br/>(PoW k-subpuzzles / Argon2id + Varint)"]
        UI --> SDK
        SDK --> Worker
        Worker --> WASM
    end

    subgraph Server["Hosting Compartido (Apache 2.4 / LiteSpeed + PHP 8.6)"]
        Static["Activos Estáticos Versionados<br/>(loader 5m + assets hash immutable)"]
        FC["Front Controller kg/index.php<br/>(CorsGuard + Uri\\WhatWg\\Url)"]
        Engine["Motor PHP 8.6<br/>(PoW Verify + Extractor + Log-Odds + PASETO v4)"]
        Store["Persistencia Aislada por Tenant<br/>(SQLite WAL -> DELETE -> flock)<br/>+ APCu solo caché"]
        Static -.-> Client
        FC --> Engine
        Engine <--> Store
    end

    subgraph ProtectedApp["Sitio Protegido (PHP 8.3+ / WordPress / Otros)"]
        FormEP["Endpoint del Formulario<br/>(Conector PHP 8.3+ / HTTP)"]
    end

    SDK -- "1. POST /kg/challenge (sin estado)" --> FC
    FC -- "2. Desafío firmado (MAC + k/d + TTL)" --> SDK
    SDK -- "3. POST /kg/verify (pre-verificación)" --> FC
    FC -- "4. Token opaco PASETO v4" --> SDK
    SDK -- "5. POST Formulario + kg_token + form_hash" --> FormEP
    FormEP -- "6. POST /kg/siteverify (Bearer secret)" --> FC
    FC -- "7. Verdict + Reason Codes + Class" --> FormEP
```

### 3.2 Flujo de verificación sin oráculo (con pre-verificación y consumo atómico)

```mermaid
sequenceDiagram
    participant B as Navegador (SDK + Rust WASM)
    participant H as Hub KeroGuard (PHP 8.6)
    participant DB as SQLite del Tenant (WAL)
    participant S as Backend del Formulario (PHP 8.3+)

    B->>H: POST /kg/challenge { siteId, action, v: 1 }
    Note over H: 100% sin estado: valida siteId + Origin (Uri\WhatWg\Url)<br/>Calcula dificultad PoW adaptativa (clamp) + TTL (\Time\Duration)<br/>Firma con MAC BLAKE2b con clave (sodium)
    H-->>B: { v: 1, cid, salt, profile, k, d, exp, mac }

    Note over B: En paralelo mientras el usuario llena el formulario:<br/>1) Resuelve k sub-desafíos PoW en Blob Web Worker (80-300 ms)<br/>2) Recolecta traza cuantizada (deltas Δt/Δx/Δy, sin texto/teclas)

    B->>H: POST /kg/verify { v: 1, siteId, cid, solutions, events_bin }
    Note over H: Orden estricto (barato -> caro):<br/>1) Tamaño <= 16 KB + JSON válido<br/>2) siteId + Origin permitido<br/>3) MAC con clave + TTL<br/>4) Verificación PoW (< 0.2 ms o Argon2id 1-5 ms)
    H->>DB: 5) INSERT ATÓMICO INTO spent_challenges (site_id, cid, exp)
    Note over DB: Si viola PRIMARY KEY -> Replay (409)
    Note over H: 6) Extracción server-side + coherencia cruzada<br/>7) Modelo aditivo log-odds (|> + PFA + clamp) + reason_codes<br/>8) Sella PASETO v4.local con verdict + reasons CIFRADOS

    alt Tráfico normal o clasificado (sin exponer veredicto)
        H-->>B: { status: "ready", token: "v4.local...", exp }
        Note over B: Pre-verificado antes del submit.<br/>Si el formulario tarda > exp, renueva en segundo plano.
    else Fracción de zona gris seleccionada (con jitter)
        H-->>B: { status: "step_up", ticket: "...", mode: "accessible_pow | motor_alt" }
        B->>H: POST /kg/verify (nuevo cid encadenado + prueba step_up)
        H-->>B: { status: "ready", token: "v4.local...", exp }
    end

    Note over B: Al hacer submit, calcula form_hash de campos clave
    B->>S: POST formulario + kg_token + kg_form_hash
    S->>H: POST /kg/siteverify (Bearer site_secret) { token, expectedAction, expectedOrigin, formHash }
    H->>DB: INSERT ATÓMICO INTO spent_tokens (site_id, jti, exp)
    H-->>S: { valid: true, verdict: "allow|challenge|honeypot|deny", class, riskScore, reasons: [...] }

    Note over S: El backend del formulario decide:<br/>- allow: procesa normalmente<br/>- honeypot: finge éxito (silencioso real, el bot nunca lo sabe)<br/>- deny/challenge: rechaza o pide recuperación accesible
```

### 3.3 Capas de defensa revisadas

#### Capa 0: Transporte, IETF Web Bot Auth y Presión Multigranular (PHP 8.6)
- **Validación estricta de `Origin`/`Referer`** mediante `Uri\WhatWg\Url` y coherencia de cabeceras `Sec-Fetch-*`.
- **Verificación opcional de IETF Web Bot Auth (*HTTP Message Signatures*):** Si una petición trae firma de agente conforme al borrador IETF Web Bot Auth y su clave pública pertenece a un directorio/emisor autorizado por el administrador, KeroGuard lo clasifica como `SIGNED_AGENT` y aplica la **política configurada para esa acción** (ej. permitir en búsquedas/reservas, exigir humano en registros/comentarios).
- **Presión de tasa compatible con CGNAT:** Contadores deslizantes en múltiples granularidades (**IPv4 `/32` y `/24`; IPv6 `/64`, `/56` y `/48`**) almacenados como hashes **seudonimizados** (`BLAKE2b(prefijo || sal_diaria_rotativa)`). La presión **nunca bloquea por `/24`** (evitando castigar redes móviles CGNAT en México y LATAM); únicamente incrementa la dificultad del PoW con `clamp()`.

#### Capa 1: Señales de Formulario sin JS (PHP 8.6 + HTML)
- **Honeypots seguros para autocompletado y lectores de pantalla:** Señuelos diseñados para no dispararse con gestores de contraseñas ni navegación asistida (`aria-hidden="true"`, `tabindex="-1"`, nombres no semánticos que no imiten `email`/`name`/`phone`, `inert`), evaluados con peso moderado (nunca bloqueo inmediato en solitario).
- **Tiempo mínimo coherente de llenado** y token de formulario de un solo uso. Aporta una señal útil incluso si el visitante tiene JavaScript deshabilitado.

#### Capa 2: Prueba de Trabajo (PoW) de Doble Perfil (Rust WASM → PHP 8.6)
El PoW actúa explícitamente como un **piso de costo económico y computacional** contra ataques de volumen (no como prueba de humanidad por sí solo). Para eliminar tanto la vulnerabilidad de tabla compartida en GPU como la varianza exponencial de un único puzzle:

1. **Perfil Estándar (`blake2b_k16`, por defecto):**
   - El desafío solicita resolver **`k = 16` sub-desafíos independientes** de dificultad `d = D - 4` sobre BLAKE2b-256 en Rust WASM dentro de un Web Worker.
   - Al dividir el trabajo en 16 sub-rompecabezas, el coeficiente de variación cae a `1/√16 = 0.25`, manteniendo el **p99 en ≈ 1.6× la media** (rango estable de **80–300 ms** en dispositivos reales, sin colas de > 1 s).
   - PHP 8.6 verifica las `k` soluciones con `k` llamadas a `sodium_crypto_generichash()` en **`< 0.2 ms`**.
2. **Perfil Memory-Hard Real (`argon2id_lite`, activable bajo ataque sostenido o en acciones críticas):**
   - Cada intento evalúa `Argon2id(m = 1–4 MiB, t = 1, p = 1)` sobre `salt || cid || nonce` con dificultad pequeña `D ≈ 5–7` (~32–128 intentos). Cada intento requiere memoria fresca por hilo, neutralizando eficazmente GPUs y ASICs.
   - PHP 8.6 verifica **una sola evaluación** ganadora mediante `sodium_crypto_pwhash()` (`1–5 ms` de CPU), con calibración obligatoria en móviles de gama baja.

#### Capa 3: Evidencia de Comportamiento Evaluada en el Servidor (PHP 8.6)
- **Qué envía el cliente (1–3 KB comprimidos):** Una traza cuantizada y submuestreada de ~150–400 eventos (deltas temporales `Δt` en ms, deltas relativos `Δx`/`Δy` redondeados, tipo de evento, indicador `isTrusted`, coordenadas relativas normalizadas al *bounding box* del objetivo y conteos de foco/scroll). **Jamás** se envían teclas pulsadas, texto, coordenadas absolutas de pantalla ni huellas estables de navegador.
- **Qué calcula PHP 8.6 (modelo aditivo en log-odds con `reason codes`):**
  - **Pruebas de coherencia cruzada (imposibles de ver para el cliente):**
    1. Relación entre el tiempo real servidor (`verify_ts - challenge_ts`), la duración declarada del PoW y la duración de la traza de eventos.
    2. Coherencia entre los eventos de entrada y el tamaño/campos rellenados del formulario (verificado con los metadatos de envío).
    3. Coherencia de cuantización temporal de `pointermove` frente a frecuencias reales de pantalla (60/120 Hz, eventos coalescidos).
  - **Señales de automatización y agentes (con ponderación calibrada y segura para accesibilidad):**
    - `isTrusted === false`: señal fuerte únicamente contra scripts JS inyectados (documentando explícitamente que CDP `Input.dispatch*` emite eventos `trusted`).
    - Detector de cambio de régimen *CUSUM* en servidor (transición brusca humano → agente *in-browser*).
    - Señales sensibles a accesibilidad (clic centrado, ausencia de `pointerover`, llenado instantáneo por autocompletado/gestor de contraseñas, trayectorias muy suaves, sonda de reloj redondeada por `performance.now()`): reciben **peso individual muy bajo y jamás bloquean por sí solas**; solo suman cuando correlacionan con múltiples incoherencias de transporte o automatización.
  - **Resultado transparente:** El motor genera una puntuación acotada (`clamp()`), una clase (`TrafficClass`) y una lista de **`reason codes`** (`['pow_ok', 'timing_mismatch', 'cusum_shift']`) visibles **únicamente** para el administrador y el backend del sitio.

#### Capa 4: Escalado Progresivo (*Step-Up*) Accesible WCAG 2.2 AA
Solo se activa para una fracción del tráfico en zona gris (con *jitter* para impedir sondeos de frontera) y siempre ofrece alternativas conformes a **WCAG 2.2 AA**:

- **Camino de Costo Accesible (por defecto para teclado/tecnologías de apoyo y disponible en 1 clic):** Un **PoW extendido de 2–5 segundos** sin ninguna ventana temporal ni destreza motora, anunciado limpiamente mediante `aria-live="polite"` («Verificando de forma segura…»). Cumple estrictamente **WCAG 2.2.1 (Tiempo ajustable)**, **2.5.1 (Gestos)** y **2.5.7 (Arrastre)**, y elimina la trampa de que el modo accesible sea un *bypass* trivial.
- **Micro-desafío motor rotativo (opcional, peso acotado):** Variantes ligeras cuya trayectoria/parámetros se validan en el servidor (con alternativa de un solo puntero sin arrastre conforme a **2.5.7**, respeto a `prefers-reduced-motion` y **2.3.1** sin parpadeos > 3 Hz). Se documenta honestamente como filtro de fricción frente a agentes CUA genéricos, no como defensa absoluta ante *solvers* dedicados.
- **Alternativas fuertes para acciones críticas (`login`, `checkout`, `recovery`):** Soporte opcional de **enlace mágico por correo** o **WebAuthn/Passkey** (que prueba presencia de usuario en autenticador), además de una **ruta visible de recuperación ante falsos positivos** con métrica dedicada en el panel.
- **Token de continuidad *first-party* (opcional):** Evita re-desafíos repetidos dentro de la misma sesión de navegación usando almacenamiento de primera parte estrictamente necesario (`sessionStorage` o cookie `HttpOnly; SameSite=Lax` explícitamente documentada), sin etiquetarlo incorrectamente como IETF Privacy Pass RFC 9576.

#### Capa 5: Tokens Criptográficos Estándar (**PASETO v4**) + Vinculación `form_hash`
En lugar de formatos ad hoc incompatibles, KeroGuard adopta el estándar **PASETO v4** construido directamente sobre `libsodium` en PHP 8.6:
- **`v4.local` (XChaCha20-Poly1305 + BLAKE2b):** Token opaco cifrado y autenticado devuelto al navegador en `/kg/verify`. Contiene `v`, `jti`, `site_id`, `action`, `origin_hash`, `verdict`, `class`, `risk_score`, `reasons`, `iat`, `exp`. El cliente no puede leer ni alterar su contenido; el backend del sitio lo valida vía `/kg/siteverify`.
- **`v4.public` (Ed25519):** Modo opcional de firma asimétrica para sitios que requieran verificación local sin petición HTTP saliente, publicando la clave pública en `/kg/public-key` en formato **JWKS** con soporte de rotación por `kid`.
- **Vinculación al contenido (`form_hash`):** Al pulsar *Enviar*, el SDK calcula un hash rápido de los campos clave del formulario y lo envía junto al token; `/kg/siteverify` verifica coherencia de `site_id`, `origin_hash`, `action` y `form_hash`, frenando ataques de *token relay* desde granjas de resolución humana.

### 3.4 Arquitectura Multi-Dominio / Multi-Tenant (Una sola instalación para N dominios)

KeroGuard soporta tres topologías nativas sin duplicar código:
1. **Hub Centralizado Multi-Dominio:** Una sola instalación en PHP 8.6 (`https://verify.tuagencia.com`) protege múltiples dominios (`sitioA.com`, `tiendaB.mx`, `appC.es`), aunque corran en otros hostings o en WordPress/PHP 8.3+, Node.js o Python.
2. **Núcleo Compartido en la misma cuenta cPanel/Plesk (*Addon Domains*):** Núcleo instalado una vez fuera de `public_html` (`/home/usuario/keroguard-core/`), compartido localmente sin latencia CORS.
3. **Instalación Dedicada por Dominio:** Aislamiento físico total para clientes que lo requieran.

```mermaid
flowchart TB
    subgraph Sites["Dominios Protegidos"]
        S1["sitioA.com (WordPress / PHP 8.3)<br/>Conector PHP 8.3+"]
        S2["tiendaB.mx (Laravel / PHP 8.6)<br/>Conector PHP 8.3+"]
        S3["appC.es (Node.js / Python)<br/>Cliente HTTP /kg/siteverify"]
    end

    subgraph Hub["Hub KeroGuard (1 instalación Apache/LiteSpeed + PHP 8.6)"]
        Assets["Activos Estáticos CORS<br/>(loader 5m + core.hash.wasm.br)"]
        FC["kg/index.php + CorsGuard<br/>(Lista blanca dinámica + Vary: Origin)"]
        Core["Motor PHP 8.6 Multi-Tenant<br/>(KDF por tenant + PASETO v4 + Web Bot Auth)"]
        DB1["sqlite/kg_site_a.sqlite (WAL)"]
        DB2["sqlite/kg_site_b.sqlite (WAL)"]
        DB3["sqlite/kg_site_c.sqlite (WAL)"]
        DBReg["sqlite/registry.sqlite (Tenants + presión opt-in)"]
        Assets -.-> S1
        Assets -.-> S2
        Assets -.-> S3
        FC --> Core
        Core <--> DB1
        Core <--> DB2
        Core <--> DB3
        Core <--> DBReg
    end

    S1 -- "Cliente: Blob Worker + CORS estricto" --> FC
    S2 -- "Cliente: Blob Worker + CORS estricto" --> FC
    S3 -- "Cliente: Blob Worker + CORS estricto" --> FC
    S1 -. "Server: POST /kg/siteverify" .-> FC
    S2 -. "Server: PASETO v4.public local o /siteverify" .-> FC
    S3 -. "Server: POST /kg/siteverify" .-> FC
```

#### Reglas de aislamiento multi-tenant
- **Un archivo SQLite por tenant** para el estado caliente (`spent_challenges`, `spent_tokens`, `rate_counters`): evita que un ataque masivo contra `sitioA.com` bloquee las escrituras SQLite de `tiendaB.mx` (problema de «vecino ruidoso»).
- **Derivación criptográfica de claves por tenant:** Una sola clave maestra generada con `random_bytes(32)` guardada **fuera del webroot** (`chmod 0600`, jamás en la BD) deriva claves independientes por sitio mediante `sodium_crypto_kdf_derive_from_key()`. Filtrar un `site_secret` nunca compromete a otros tenants.
- **Blob URL Web Worker:** El SDK instancia el Worker mediante `URL.createObjectURL(new Blob([...]))` bajo el origen del sitio cliente y carga el `.wasm` desde el Hub vía `fetch(..., { mode: 'cors' })`. Incluye fallback seguro por *time-slicing* si una política CSP estricta bloquea `blob:`.
- **Política `failOpen`/`failClosed` por acción** (ej. abierto en comentarios, cerrado en login/pagos) con timeout estricto de `1500 ms` en el conector.
- **Defensa colectiva entre dominios estrictamente `opt-in` por tenant:** Desactivada por defecto para respetar la separación de responsables del tratamiento bajo el RGPD cuando una agencia atiende clientes distintos.

---

## 4. Ingeniería para Hosting Compartido (Apache 2.4 / LiteSpeed + PHP 8.6)

### 4.1 Restricciones reales y persistencia segura

| Restricción de hosting compartido | Solución en KeroGuard v2.0 |
| :--- | :--- |
| Sin root, Docker, Node.js ni Redis en servidor | Backend 100% PHP 8.6 puro; Rust y TypeScript se compilan en CI a activos estáticos (`.js`, `.wasm`, `.br`, `.gz`). |
| **APCu no es fiable para anti-replay** (por pool PHP-FPM/LSAPI o reinicios) | Cascada estricta para estado de seguridad: **1) SQLite 3 WAL por tenant** → **2) SQLite 3 DELETE** (ante NFS) → **3) `AtomicFileStore` (`flock` + validación estricta de `file_put_contents`/`fclose`)**. Si fallan las tres, aplica *fail-closed* y alerta en `setup-check.php`. **APCu queda solo como caché de lectura / *rate-limit***. |
| `flock()` puede fallar silenciosamente en NFS | `setup-check.php` ejecuta una **prueba real de bloqueo entre dos procesos** durante la instalación en vez de asumirlo. |
| Límites de CloudLinux LVE (20–30 *Entry Processes*, 1 CPU, 128 MB RAM) | `/kg/challenge` es **100% sin estado** (0 escrituras en disco); `/kg/verify` ejecuta validación de barato a caro y 1 sola escritura atómica; GC probabilístico (1% de peticiones, `< 2 ms`). |
| Protección de secretos y bases SQLite | **Regla obligatoria:** claves maestras y archivos `.sqlite` residen **siempre fuera de `public_html`** (ej. `/home/usuario/keroguard-data/`), usando `.htaccess` únicamente como segunda línea de defensa. |
| Diversidad de servidores (Apache + PHP-FPM y LiteSpeed + LSAPI) | Matriz de pruebas en CI y en hosting compartido real cubriendo Apache 2.4 + PHP-FPM y OpenLiteSpeed/LiteSpeed + LSAPI. |

### 4.2 Configuración `.htaccess` corregida para producción (Apache 2.4 / LiteSpeed)

```apache
# =====================================================================
# KeroGuard v2.0 - Configuración Apache 2.4 / LiteSpeed (Shared Hosting)
# Nota: Colocar bases SQLite y llaves SIEMPRE fuera de public_html.
# =====================================================================

Options -Indexes

# 1. Tipos MIME estándar (RFC 9239 para JS y streaming para WASM)
AddType application/wasm .wasm
AddType text/javascript .js .mjs

# 2. Enrutamiento limpio (Front Controller) y negociación Brotli / Gzip
<IfModule mod_rewrite.c>
    RewriteEngine On

    # Evitar doble compresión por mod_deflate en archivos ya comprimidos
    RewriteRule \.(br|gz)$ - [E=no-gzip:1]

    # Servir activos precompilados Brotli (.br)
    RewriteCond %{HTTP:Accept-Encoding} br
    RewriteCond %{REQUEST_FILENAME}\.br -f
    RewriteRule ^(.+\.(wasm|js))$ $1.br [QSA,L,E=no-gzip:1]

    # Fallback a activos precompilados Gzip (.gz)
    RewriteCond %{HTTP:Accept-Encoding} gzip
    RewriteCond %{REQUEST_FILENAME}\.gz -f
    RewriteRule ^(.+\.(wasm|js))$ $1.gz [QSA,L,E=no-gzip:1]

    # Front Controller para todos los endpoints dinámicos (/kg/*)
    # Las cabeceras Cache-Control, CORS dinámico y OPTIONS se emiten en PHP 8.6
    RewriteRule ^kg/(challenge|verify|siteverify|public-key|health)$ kg/index.php?r=$1 [QSA,L]
</IfModule>

<IfModule mod_headers.c>
    # Content-Encoding y tipos exactos para variantes comprimidas
    <FilesMatch "\.wasm\.br$">
        ForceType application/wasm
        Header set Content-Encoding br
    </FilesMatch>
    <FilesMatch "\.wasm\.gz$">
        ForceType application/wasm
        Header set Content-Encoding gzip
    </FilesMatch>
    <FilesMatch "\.js\.br$">
        ForceType text/javascript
        Header set Content-Encoding br
    </FilesMatch>
    <FilesMatch "\.js\.gz$">
        ForceType text/javascript
        Header set Content-Encoding gzip
    </FilesMatch>

    # Vary: Accept-Encoding obligatorio en TODAS las respuestas (comprimidas y sin comprimir)
    <FilesMatch "\.(wasm|js)(\.br|\.gz)?$">
        Header append Vary Accept-Encoding
        Header set X-Content-Type-Options "nosniff"
        Header set Access-Control-Allow-Origin "*"
        Header set Cross-Origin-Resource-Policy "cross-origin"
    </FilesMatch>

    # Loader estable SIN hash: caché corta (5 min) para propagar actualizaciones rápido
    <FilesMatch "^keroguard\.min\.js(\.br|\.gz)?$">
        Header set Cache-Control "public, max-age=300, stale-while-revalidate=60"
    </FilesMatch>

    # Activos versionados CON hash (ej. core.3f9a1c.wasm, sdk.9b2e4d.js): caché inmutable 1 año
    <FilesMatch "\.[0-9a-f]{8}\.(wasm|js)(\.br|\.gz)?$">
        Header set Cache-Control "public, max-age=31536000, immutable"
    </FilesMatch>
</IfModule>

# 3. Segunda línea de defensa contra acceso directo a archivos sensibles
<FilesMatch "\.(sqlite|sqlite3|sqlite-wal|sqlite-shm|db|key|pem|env|lock)$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Deny from all
    </IfModule>
</FilesMatch>
```

*(Nota de rendimiento CORS: `CorsGuard` en `kg/index.php` responde `OPTIONS` con `Access-Control-Max-Age: 600` y soporta además payloads JSON enviados con `Content-Type: text/plain` para evitar el viaje *preflight* en peticiones simples, manteniendo validación estricta de `Origin` y tamaño ≤ 16 KB).*

---

## 5. Estructura del Monorepo, Código de Referencia y Contratos API

### 5.1 Estructura del repositorio

```text
keroguard/
├── docs/
│   ├── THREAT_MODEL.md            # Modelo de amenazas completo (relay, CGNAT, CUA, DoS al Hub)
│   ├── PROTOCOL_V1.md             # Especificación formal del protocolo v1 y PASETO v4
│   └── PRIVACY_DPIA_TEMPLATE.md   # Plantilla de Aviso de Privacidad y DPIA (RGPD / LFPDPPP)
│
├── packages/
│   ├── core-wasm/                 # Rust (Edition 2024+, wasm32-unknown-unknown, build MVP único)
│   │   ├── Cargo.toml             # opt-level="z", lto=true, codegen-units=1, panic="abort"
│   │   └── src/
│   │       ├── lib.rs             # Exportaciones FFI mínimas (alloc, solve_*, encode_events, free)
│   │       ├── pow_blake2b.rs     # PoW k sub-desafíos BLAKE2b-256 (baja varianza)
│   │       ├── pow_argon2.rs      # Perfil memory-hard real (Argon2id ligero)
│   │       └── codec.rs           # Compresión binaria delta + varint de traza de eventos
│   │
│   ├── client-sdk/                # TypeScript 7.0 (tsc --noEmit) -> ES2022 + feature detection ES2026
│   │   ├── tsconfig.json          # strict: true, types: [], erasableSyntaxOnly: true
│   │   └── src/
│   │       ├── loader.ts          # Cargador ligero sin hash (keroguard.min.js)
│   │       ├── index.ts           # API pública, pre-verificación, renovación de token y form_hash
│   │       ├── collector.ts       # Recolector cuantizado (NO calcula características ni puntúa)
│   │       ├── blob-worker.ts     # Web Worker vía Blob URL + fallback time-slicing ante CSP estricta
│   │       ├── component.ts       # Web Component <kero-guard> (Shadow DOM + ARIA + i18n es/en/pt)
│   │       ├── step-up-ui.ts      # Camino de costo accesible (PoW largo) + micro-reto WCAG 2.2 AA
│   │       └── i18n/              # Traducciones es.ts, en.ts, pt.ts
│   │
│   ├── server-php/                # Núcleo PHP 8.6+ (PSR-4 estricta, 0 deps externas en runtime)
│   │   ├── composer.json          # "php": ">=8.6", ext-sodium, ext-json
│   │   └── src/
│   │       ├── KeroGuard.php      # Fachada principal (#[NoDiscard] + assertAllowed())
│   │       ├── Config/
│   │       │   ├── PolicyConfig.php       # Readonly class con valores por defecto (PHP 8.6)
│   │       │   ├── ActionPolicy.php       # Política por acción (umbrales, failOpen, allowSignedAgents)
│   │       │   ├── SiteConfig.php         # Configuración de tenant (siteId, allowedOrigins, optInCollective)
│   │       │   └── TenantRegistry.php     # Registro multi-dominio con caché opcional APCu
│   │       ├── Crypto/
│   │       │   ├── KeyRing.php            # Clave maestra fuera de webroot + KDF por tenant + kid
│   │       │   ├── ChallengeMac.php       # MAC con clave BLAKE2b (sodium_crypto_generichash)
│   │       │   ├── PowVerifier.php        # Verificador k-subpuzzles (<0.2ms) y Argon2id (1-5ms)
│   │       │   ├── PasetoV4.php           # PASETO v4.local (XChaCha20) y v4.public (Ed25519/JWKS)
│   │       │   └── WebBotAuthVerifier.php # Verificador IETF HTTP Message Signatures
│   │       ├── Engine/
│   │       │   ├── TraceDecoder.php       # Decodificador delta+varint de traza cliente
│   │       │   ├── FeatureExtractor.php   # Extracción server-side + pruebas de coherencia cruzada
│   │       │   ├── Signal.php             # Readonly DTO { code, logOdds, evidence }
│   │       │   ├── RiskPipeline.php       # Modelo aditivo log-odds (|> + PFA ? + clamp()) + reasons
│   │       │   ├── TrafficClass.php       # Enum: Human, SignedAgent, BotScript, Automation, AiAgent
│   │       │   ├── Verdict.php            # Enum: Allow, StepUp, Honeypot, Deny
│   │       │   └── VerificationResult.php # DTO inmutable con assertAllowed() y __debugInfo seguro
│   │       ├── Storage/
│   │       │   ├── SecurityStoreInterface.php
│   │       │   ├── SqliteTenantStore.php  # 1 SQLite WAL por tenant, INSERT atómico, fallback DELETE
│   │       │   ├── AtomicFileStore.php    # Fallback universal con flock() + validación estricta PHP 8.6
│   │       │   └── RateLimitCache.php     # Contadores multigranulares CGNAT (APCu opcional / SQLite)
│   │       └── Http/
│   │           ├── FrontController.php    # Enrutador kg/index.php (límite 16 KB, JSON estricto)
│   │           ├── CorsGuard.php          # Origin (Uri\WhatWg\Url) + OPTIONS Max-Age + Vary: Origin
│   │           ├── ChallengeHandler.php   # POST /kg/challenge (sin estado)
│   │           ├── VerifyHandler.php      # POST /kg/verify (respuesta opaca, consumo atómico)
│   │           ├── SiteVerifyHandler.php  # POST /kg/siteverify (veredicto + reason codes)
│   │           ├── PublicKeyHandler.php   # GET /kg/public-key (JWKS Ed25519)
│   │           └── HealthHandler.php      # GET /kg/health (llave admin obligatoria)
│   │
│   └── connectors/                # Conectores ligeros compatibles con PHP 8.3+
│       ├── php-client/            # Cliente HTTP /kg/siteverify + PASETO v4.public (PHP >= 8.3)
│       ├── wordpress-plugin/      # Plugin WP (PHP >= 8.3): Login, Comentarios, CF7, WPForms
│       └── laravel-middleware/    # Middleware PSR-15 / Laravel (PHP >= 8.3)
│
├── deploy/
│   ├── apache/.htaccess
│   ├── setup-check.php            # Sintaxis retrocompatible + prueba real flock() multi-proceso
│   └── shared-hosting-bundle/     # Empaquetador ZIP listo para cPanel/Plesk/FTP
└── tests/
    ├── redteam/                   # Agentes reales (Playwright MCP, Browser-Use, CUA) + token relay
    ├── accessibility/             # Protocolos manuales NVDA/JAWS/VoiceOver/Voice Control + axe-core
    └── benchmarks/                # Scripts k6 / oha sobre Apache+FPM y OpenLiteSpeed+LSAPI
```

### 5.2 Diseño idiomático en PHP 8.6 (PSR-4 limpio y modelo aditivo explicable)

Cada clase vive en su archivo PSR-4 correspondiente. `RiskPipeline` recibe la traza decodificada en el servidor, aplica salida temprana si el PoW falla y combina las señales mediante un **modelo aditivo en *log-odds*** con `reason codes`:

```php
<?php
// packages/server-php/src/Engine/RiskPipeline.php
declare(strict_types=1);

namespace KeroGuard\Engine;

use Time\Duration;
use KeroGuard\Config\ActionPolicy;

final class RiskPipeline
{
    public function __construct(
        private readonly FeatureExtractor $extractor,
    ) {}

    #[\NoDiscard('Debes inspeccionar o invocar assertAllowed() sobre el resultado de KeroGuard.')]
    public function evaluate(
        ServerContext $ctx,
        ActionPolicy $policy,
        Duration $elapsed,
    ): VerificationResult {
        $evaluatedAt = time();

        // Salida temprana (barato -> caro): si el PoW es inválido, rechazar sin puntuar traza
        if (!$ctx->powValid) {
            return new VerificationResult(
                verdict: Verdict::Deny,
                classification: TrafficClass::BotScript,
                riskScore: 1.0,
                reasons: ['pow_invalid'],
                evaluatedAt: $evaluatedAt,
                elapsed: $elapsed,
                monitorMode: $policy->monitorMode,
            );
        }

        // Agente firmado criptográficamente (IETF Web Bot Auth)
        if ($ctx->signedAgentId !== null) {
            $verdict = $policy->verdictForSignedAgent($ctx->signedAgentId);
            return new VerificationResult(
                verdict: $verdict,
                classification: TrafficClass::SignedAgent,
                riskScore: $verdict === Verdict::Allow ? 0.05 : 0.95,
                reasons: ['web_bot_auth:' . $ctx->signedAgentId],
                evaluatedAt: $evaluatedAt,
                elapsed: $elapsed,
                monitorMode: $policy->monitorMode,
            );
        }

        // Extracción server-side + pipeline funcional PHP 8.6 (|> + PFA ? + clamp)
        $signals = $this->extractor->extractSignals($ctx);
        $riskScore = $signals
            |> $this->sumLogOdds(?, $policy->priorLogOdds)
            |> $this->sigmoid(?)
            |> clamp(?, min: 0.0, max: 1.0);

        $reasons = array_values(array_map(
            static fn(Signal $s): string => $s->code,
            array_filter($signals, static fn(Signal $s): bool => abs($s->logOdds) >= 0.15),
        ));

        $verdict = match (true) {
            $policy->monitorMode                  => Verdict::Allow,
            $riskScore < $policy->allowThreshold  => Verdict::Allow,
            $riskScore < $policy->blockThreshold  => Verdict::StepUp,
            $policy->honeypotOnHighRisk           => Verdict::Honeypot,
            default                               => Verdict::Deny,
        };

        return new VerificationResult(
            verdict: $verdict,
            classification: $this->classify($riskScore, $signals),
            riskScore: $riskScore,
            reasons: $reasons,
            evaluatedAt: $evaluatedAt,
            elapsed: $elapsed,
            monitorMode: $policy->monitorMode,
        );
    }

    /** @param list<Signal> $signals */
    private function sumLogOdds(array $signals, float $prior): float
    {
        $total = $prior;
        foreach ($signals as $signal) {
            $total += $signal->logOdds;
        }
        return $total;
    }

    private function sigmoid(float $x): float
    {
        return 1.0 / (1.0 + exp(-$x));
    }
}
```

Y en `VerificationResult.php`, además de `#[\NoDiscard]`, se expone `assertAllowed()` para evitar que un integrador almacene el objeto y olvide comprobarlo:

```php
public function assertAllowed(): void
{
    if ($this->verdict !== Verdict::Allow) {
        throw new VerificationDeniedException($this);
    }
}
```

### 5.3 Contratos de API HTTP (Protocolo v1)

| Endpoint | Método | Autenticación | Entrada | Salida |
| :--- | :---: | :---: | :--- | :--- |
| `/kg/challenge` | `POST` | Pública (`siteId` + `Origin` autorizado) | `{ "v": 1, "siteId": "kg_site_a", "action": "signup" }` | `{ "v": 1, "cid": "...", "salt": "<hex>", "profile": "blake2b_k16", "k": 16, "d": 10, "exp": 1797458000, "mac": "<b64>" }` |
| `/kg/verify` | `POST` | Pública (`siteId` + `Origin` autorizado) | `{ "v": 1, "siteId": "kg_site_a", "cid": "...", "solutions": [...], "events": "<b64_varint>", "stepUp": null }` | `{ "status": "ready", "token": "v4.local...", "exp": 1797458120 }` **o** `{ "status": "step_up", "ticket": "...", "mode": "accessible_pow" }` *(nunca expone `deny`, `honeypot` ni puntuación)* |
| `/kg/siteverify` | `POST` | Server-to-Server (`Authorization: Bearer <site_secret>`) | `{ "token": "v4.local...", "expectedAction": "signup", "expectedOrigin": "https://sitioA.com", "formHash": "<b64>" }` | `{ "valid": true, "verdict": "allow\|step_up\|honeypot\|deny", "class": "HUMAN", "riskScore": 0.14, "reasons": ["pow_ok"], "monitorMode": false }` |
| `/kg/public-key` | `GET` | Pública (cacheable) | *(Ninguna)* | `{ "keys": [{ "kid": "2026-12", "kty": "OKP", "crv": "Ed25519", "x": "<b64url>" }] }` |
| `/kg/health` | `GET` | **Llave admin obligatoria** (`Authorization: Bearer <admin_key>`) | *(Ninguna)* | `{ "status": "ok", "storage": "sqlite-wal", "tenants": 12 }` |

---

## 6. Privacidad, Seguridad y Accesibilidad (WCAG 2.2 AA)

1. **Privacidad rigurosa (RGPD / Directiva ePrivacy / LFPDPPP):**
   - **Sin cookies de rastreo ni *browser fingerprinting* entre sitios:** No se generan identificadores persistentes ni se extraen huellas de Canvas/WebGL/fuentes. La lista de propiedades de entorno es cerrada y estrictamente necesaria para seguridad del servicio (art. 5.3 ePrivacy).
   - **Datos seudonimizados y retención mínima:** Las subredes de IP se **seudonimizan** con `BLAKE2b(prefijo || sal_diaria)` (con rotación cada 24 h); la traza cuantizada de eventos se descarta inmediatamente tras calcular la puntuación en PHP 8.6 (no se almacena en disco ni se usa para identificar individuos, evitando la categoría de datos biométricos del art. 9 RGPD); los agregados de panel se retienen 30 días.
   - **Documentación legal operativa:** El repositorio incluirá `PRIVACY_DPIA_TEMPLATE.md` con una plantilla de aviso de privacidad y evaluación de impacto (DPIA) para los sitios que integren KeroGuard.
2. **Accesibilidad verificable WCAG 2.2 Nivel AA:**
   - Cumplimiento explícito de **2.2.1** (Tiempo ajustable — sin ventanas de tiempo obligatorias en el modo accesible), **2.3.1** (Tres destellos + `prefers-reduced-motion`), **2.5.1** (Gestos del puntero), **2.5.7** (Movimientos de arrastre con alternativa de un solo puntero) y **3.3.8** (Autenticación accesible).
   - **Internacionalización (`i18n`):** Textos del widget, mensajes de error y anuncios `aria-live` en **español (`es`), inglés (`en`) y portugués (`pt`)** desde v1.0.
   - **Criterio de salida obligatorio:** **0 bloqueos** en pruebas reales con **NVDA + Firefox, JAWS + Chrome, VoiceOver (macOS/iOS), Voice Control, TalkBack y Switch Access** (además de 0 errores en `axe-core`).
3. **Resistencia operativa y criptográfica:**
   - **Modo Monitor / Sombra activado por defecto** durante los primeros 7–14 días en cada sitio nuevo: puntúa, registra `reason codes` y muestra en el panel «qué habría bloqueado» sin afectar a ningún usuario real.
   - Rotación de claves sin interrupción (`kid` en `KeyRing` y JWKS); `failOpen`/`failClosed` por acción; claves maestras fuera del webroot (`0600`).

---

## 7. Plan Detallado de Desarrollo de Software (Roadmap Revisado — 17 Semanas)

Duración realista estimada: **17 semanas (7 fases)** para 1–2 ingenieros, priorizando un **MVP funcional (`v0.1`) en la semana 5** para recolectar datos reales cuanto antes.

### Fase 0: Especificación, Modelo de Amenazas y Matriz de Entornos (Semanas 1–2)
**Objetivo:** Fijar las bases de seguridad, protocolo y compatibilidad antes de escribir lógica heurística.
- **Tareas clave:**
  - Redactar `docs/THREAT_MODEL.md` (cubriendo scripts HTTP, *headless*/CDP, CUA, granjas humanas/*token relay*, proxies residenciales, CGNAT, DoS al Hub y agentes legítimos firmados) y `docs/PROTOCOL_V1.md` (formatos exactos, PASETO v4, orden de validación).
  - Inicializar el monorepo (`core-wasm`, `client-sdk`, `server-php`, `connectors/`).
  - Configurar CI: `cargo test` + `wasm-opt -Oz`, **TypeScript 7.0** (`tsc --noEmit` + bundler ES2022), **PHP 8.6** (`PHPStan` nivel máximo + `PHPUnit 12`) y pruebas de conectores en **PHP 8.3, 8.4, 8.5 y 8.6**.
  - Montar matriz de entornos de prueba: **Apache 2.4 + PHP-FPM**, **OpenLiteSpeed + LSAPI** y **1 cuenta real de hosting compartido cPanel**.
- **Criterio de aceptación:** Especificación v1 cerrada; CI verde en los 3 lenguajes; primer binario `.wasm.br` `< 15 KB` servido correctamente por Apache y LiteSpeed con `Vary: Accept-Encoding` y `application/wasm`.

### Fase 1: MVP Funcional `v0.1` — Costo (PoW), PASETO v4, Modo Monitor y Plugin WordPress (Semanas 3–5)
**Objetivo:** Entregar en la semana 5 una versión ya desplegable y útil en producción (en modo monitor o protección PoW) para empezar a probar en hostings reales.
- **Tareas clave:**
  - Implementar en Rust (`pow_blake2b.rs`, `pow_argon2.rs`) el PoW **`k = 16` sub-desafíos BLAKE2b** y el perfil **Argon2id ligero**, con 50 vectores de prueba deterministas compartidos Rust ↔ PHP 8.6.
  - Implementar en PHP 8.6: `/kg/challenge` sin estado (MAC con clave + `\Time\Duration`), `/kg/verify` con respuesta opaca y **orden estricto barato→caro + `INSERT` atómico**, `/kg/siteverify`, `PasetoV4.php` (`v4.local`), `SqliteTenantStore.php` (WAL con fallback a DELETE y `AtomicFileStore` con `flock()`), honeypots compatibles con autocompletado y **Modo Monitor**.
  - Implementar el **SDK básico** (`loader.ts`, `blob-worker.ts`, pre-verificación, renovación en segundo plano y `form_hash`).
  - Construir el **conector `php-client` y el Plugin de WordPress básico en PHP 8.3+** (protegiendo login, comentarios y Contact Form 7) + `setup-check.php` (retrocompatible y con prueba real de `flock()` multi-proceso).
- **Criterio de aceptación:** `0` *replays* en prueba concurrente contra SQLite WAL; `p99` del PoW `< 600 ms` en un móvil Android de gama baja de referencia; verificación PHP 8.6 `< 0.5 ms` en perfil estándar; instalación funcional en `< 5 minutos` en cPanel real + WordPress PHP 8.3 (**Release `v0.1`**).

### Fase 2: Evidencia de Comportamiento Server-Side y Despliegue en Sombra (Semanas 6–8)
**Objetivo:** Implementar el motor de extracción en PHP 8.6 y empezar a recolectar distribuciones reales de tráfico sin falsos positivos.
- **Tareas clave:**
  - Implementar `collector.ts` + `codec.rs` (captura cuantizada y compresión delta+varint `1–3 KB`, sin PII ni texto).
  - Implementar en PHP 8.6: `TraceDecoder.php`, `FeatureExtractor.php` (coherencia cruzada tiempo/PoW/campos/frecuencia 60-120 Hz + detector *CUSUM*) y `RiskPipeline.php` (modelo aditivo log-odds con `|>` + PFA `?` + `clamp()` + `reason codes`).
  - Desplegar en **Modo Sombra** en 2–3 sitios propios reales (con aviso de privacidad visible) para recolectar estadísticas reales segmentadas por subgrupo (escritorio, móvil, teclado, gestores de contraseñas).
- **Criterio de aceptación:** Pipeline de extracción en PHP 8.6 `< 2 ms` p95 para 400 eventos; primeras distribuciones reales recolectadas y auditables por `reason code` sin impacto en usuarios reales.

### Fase 3: Step-Up Accesible WCAG 2.2 AA, Recuperación e Internacionalización (Semanas 9–10)
**Objetivo:** Construir el flujo progresivo sin barreras para zona gris y garantizar accesibilidad real.
- **Tareas clave:**
  - Implementar `<kero-guard>` (Shadow DOM + temas claro/oscuro + `i18n` `es`/`en`/`pt`).
  - Implementar el **Camino de Costo Accesible** (PoW extendido 2–5 s sin ventanas temporales, `aria-live="polite"`) y la **ruta de recuperación de falsos positivos** (con soporte opcional de enlace mágico por correo o WebAuthn para acciones críticas).
  - Implementar variantes rotativas del micro-desafío motor con alternativa sin arrastre (**WCAG 2.5.7 / 2.5.1**) y respeto a `prefers-reduced-motion` (**2.3.1**).
  - Ejecutar suite `axe-core` + pruebas manuales reales con NVDA, JAWS, VoiceOver, Voice Control, TalkBack y Switch Access.
- **Criterio de aceptación:** **0 bloqueos** en todas las tecnologías de apoyo probadas; `0` errores críticos `axe-core`; bundle JS `< 10 KB` Brotli y WASM `< 20 KB` Brotli.

### Fase 4: Hub Multi-Tenant Aislado, Web Bot Auth y Rendimiento en Hosting Real (Semanas 11–12)
**Objetivo:** Escalar de sitio único a Hub comercial/agencia capaz de proteger decenas de dominios con aislamiento estricto.
- **Tareas clave:**
  - Implementar `TenantRegistry.php`, `CorsGuard.php` (`Origin` validado con `Uri\WhatWg\Url`, `OPTIONS Max-Age`, `Vary: Origin`), aislamiento de **1 archivo SQLite por tenant**, derivación de claves (`sodium_crypto_kdf_derive_from_key`) y **`failOpen`/`failClosed` por acción**.
  - Implementar `PasetoV4` en modo `v4.public` (Ed25519) + `/kg/public-key` en formato **JWKS** con rotación `kid`.
  - Implementar **rate-limiting multigranular CGNAT** (APCu opcional + SQLite) y defensa colectiva **`opt-in`** por tenant.
  - Implementar `WebBotAuthVerifier.php` (soporte inicial para firmas de agentes **IETF Web Bot Auth** con política por acción).
  - Ejecutar pruebas de carga con **`k6` / `oha`** contra Apache+FPM, OpenLiteSpeed+LSAPI y cPanel real.
- **Criterio de aceptación:** **50–100 req/s sostenidas en `/kg/verify`** y **`> 300 req/s` en `/kg/challenge`** en entorno compartido realista con `0` `database is locked`; prueba de aislamiento confirmando que saturar 1 tenant no degrada > 10% la latencia p95 de los demás tenants.

### Fase 5: Red-Teaming con Agentes Reales y Calibración Estadística (Semanas 13–15)
**Objetivo:** Evaluar el sistema contra amenazas reales de 2026 y calibrar pesos con datos reales recolectados desde la Fase 2.
- **Tareas clave:**
  - Ejecutar suite adversaria (`tests/redteam/`) con herramientas y **agentes reales**:
    - Scripts HTTP, ataques de *replay* concurrentes, *cross-domain token swap*, *Origin spoofing* y *token relay* (validando `form_hash`).
    - Playwright y Puppeteer con plugins *stealth* y **Playwright MCP**.
    - Agentes IA reales (*Browser-Use* y CUA actuales) contra formularios de prueba.
    - Construcción deliberada de un *solver* automatizado del micro-reto para medir el piso real de costo.
  - Calibrar los pesos *log-odds* usando los datos recolectados en modo sombra (Fase 2–4), reportando métricas **por subgrupo** (escritorio, móvil, teclado, tecnologías de apoyo) con **intervalos de confianza** explícitos (en lugar de un AUC sintético).
  - Completar conectores adicionales (**Middleware Laravel/Symfony PHP 8.3+** y ejemplos de cliente HTTP en Node.js/Python).
- **Criterio de aceptación:** Informe de *red-teaming* publicado con tasas reales por subgrupo e intervalos de confianza; `0` fugas de veredicto/oráculo en `/kg/verify`; `0` bloqueos en sesiones de tecnología de apoyo.

### Fase 6: Panel Mínimo, Documentación Legal y Lanzamiento `v1.0` (Semanas 16–17)
**Objetivo:** Empaquetar el producto para adopción en 5 minutos en cualquier hosting compartido moderno.
- **Tareas clave:**
  - Construir micro-panel opcional (desactivable, protegido con autenticación) para gestionar tenants (`site_id`, `allowed_origins`, `failOpen` por acción, modo monitor) y visualizar agregados anónimos de 30 días (distribución de clases, `reason codes` principales, tasa de recuperación de falsos positivos).
  - Finalizar `docs/PRIVACY_DPIA_TEMPLATE.md` y guías visuales de despliegue en cPanel, Plesk, DirectAdmin y WordPress.
  - Generar artefactos oficiales de lanzamiento: paquete Composer (`server-php` PHP 8.6+, `php-client` PHP 8.3+), paquete npm (`client-sdk`), plugin WordPress ZIP y paquete ZIP «subir por FTP y listo».
- **Criterio de aceptación:** Checklist completo de seguridad y accesibilidad verificado; auditoría de la capa criptográfica (interna o externa según presupuesto); publicación de **`v1.0.0`**.

---

## 8. Presupuestos de Rendimiento y Matriz de Riesgos

### 8.1 Presupuestos técnicos realistas (SLOs objetivo)

| Métrica | Presupuesto objetivo |
| :--- | :--- |
| Tamaño binario `core.<hash>.wasm.br` | **≤ 20 KB** |
| Tamaño SDK cliente (`loader` + `sdk.<hash>.js.br`) | **≤ 10 KB** |
| Tiempo PoW cliente (`blake2b_k16`, móvil gama baja) | **80 – 300 ms** (p99 **< 600 ms**, 0 ms bloqueo UI) |
| Latencia verificación servidor PHP 8.6 (p95, perfil estándar) | **≤ 2 ms** (perfil Argon2id: **≤ 6 ms**) |
| Rendimiento sostenido en hosting compartido típico (CloudLinux LVE) | **50–100 req/s** en `/kg/verify` · **> 300 req/s** en `/kg/challenge` |
| Consumo de memoria por petición PHP 8.6 | **≤ 8 MB** |
| Dependencias externas de terceros en tiempo de ejecución | **0** (100% autoalojado) |

### 8.2 Matriz de riesgos y mitigaciones

| Riesgo | Impacto | Probabilidad | Mitigación concreta |
| :--- | :---: | :---: | :--- |
| **Sitios clientes (ej. WordPress) aún en PHP 8.3–8.5 mientras el Hub exige PHP 8.6** | Alto | Alta | Separación arquitectónica: el núcleo/Hub exige **PHP 8.6+**, pero todos los conectores clientes (incluido el plugin de WordPress) corren en **PHP 8.3+**. `setup-check.php` diagnostica versiones antiguas sin *Parse Error*. |
| **Hosting compartido sin `pdo_sqlite` o NFS incompatible con WAL/`flock()`** | Alto | Media | Cascada estricta para estado de seguridad: `SQLite WAL → SQLite DELETE → AtomicFileStore (flock)` con prueba multi-proceso real en `setup-check.php`; APCu jamás se usa para anti-replay. |
| **Vecino ruidoso en Hub Multi-Tenant (ataque a un dominio satura SQLite)** | Alto | Media | **Un archivo SQLite independiente por tenant** para el estado caliente (`spent` y `rate`), aislando los bloqueos de escritura por sitio. |
| **Falsos positivos en tecnologías de apoyo, gestores de contraseñas o CGNAT** | Alto | Media | Señales compartidas con AT tienen peso débil y nunca bloquean solas; rate-limiting multigranular solo sube PoW; **camino de costo accesible sin ventanas temporales** + **Modo Monitor** inicial por defecto. |
| **Falsificación de telemetría o ingeniería inversa del WASM** | Medio | Alta | Principio de Kerckhoffs: el cliente no calcula ni sella puntuaciones; **PHP 8.6** extrae características, aplica coherencia cruzada y mantiene las reglas privadas y actualizables al instante. |
| **Ataques de *token relay* desde granjas de resolución humana** | Alto | Media | TTL corto (60–120 s), consumo atómico de un solo uso y vinculación del token PASETO v4 a `site_id`, `origin_hash`, `action` y **`form_hash`**. |
| **Política CSP restrictiva (`worker-src` sin `blob:`) o navegadores sin ES2026** | Medio | Media | SDK compilado a **ES2022 + feature detection ES2026**; documentación de directiva CSP mínima (`worker-src 'self' blob:`) + fallback por *time-slicing* si `blob:` está bloqueado. |
| **Indisponibilidad temporal del Hub afectando a múltiples dominios** | Alto | Baja | Política `failOpen`/`failClosed` configurable **por acción** con timeout de `1500 ms` en el conector + opción de verificación local **PASETO `v4.public` (Ed25519)** sin llamada de red. |

---

## 9. Próximos Pasos Inmediatos

1. **Iniciar la Fase 0:** Crear la estructura inicial del monorepo en este directorio (`docs/THREAT_MODEL.md`, `docs/PROTOCOL_V1.md`, `packages/core-wasm`, `packages/client-sdk`, `packages/server-php` en PHP 8.6 y `packages/connectors/php-client` en PHP 8.3+).
2. **Entorno local configurado (Laragon + VirtualHost):** El entorno de desarrollo corre sobre **Laragon** (Apache `2.4.71`, VirtualHost `http://keroguard.test:8080` con `DocumentRoot` en `public/` y `AllowOverride All`) con **PHP 8.6.1** (con `sodium`, `json`, `pdo_sqlite`), **PHP 8.3.37** (para validar conectores), **Composer**, **Node.js v24.20.0** y **Rust 1.99.0** (`wasm32-unknown-unknown`). Solo queda pendiente instalar `wasm-opt` en el `PATH` cuando se optimicen builds WASM de producción. Ver rutas exactas y nota del `PATH` en [AGENTS.md](./AGENTS.md) (sección 4).
