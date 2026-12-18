---
trigger: model_decision
description: Reglas estrictas para el SDK cliente y Web Component en packages/client-sdk/ (TypeScript 7.0 -> ES2022 + feature detection ES2026, Blob Worker, privacidad, WCAG 2.2 AA e i18n).
---

# Reglas de Dominio: SDK Cliente y Widget (`packages/client-sdk/`)

## 1. TypeScript 7.0, target ES2022 y detección de ES2026
- Usar **TypeScript 7.0** para verificación de tipos (`tsc --noEmit`) con `strict: true`, `noUncheckedIndexedAccess: true`, `types: []` y `erasableSyntaxOnly: true`; la transpilación y empaquetado los realiza el *bundler*.
- Compilar el bundle de salida a **`target: "es2022"`** (nunca asumir soporte universal de ES2026 en Safari/iOS o móviles antiguos).
- Aprovechar APIs de **ES2026** únicamente mediante **detección de características (*feature detection*)** — nunca por versión de navegador ni User-Agent:
  - Ejemplo obligatorio: comprobar `typeof Uint8Array.prototype.toBase64 === 'function'` antes de invocar `.toBase64()`, con fallback compacto `< 400 B`.
- **Cero dependencias de terceros en runtime.**
- **Presupuesto duro:** `loader` + `sdk.<hash>.js.br ≤ 10 KB` (Brotli). Separar el cargador sin hash (`keroguard.min.js`, caché 5 min) de los bundles con hash inmutable (`sdk.<8hex>.js`).

## 2. Principios de recolección, privacidad y rendimiento
- **El cliente solo recolecta y cuantiza; nunca calcula características ni puntúa.**
- **Privacidad absoluta en `collector.ts`:**
  - **PROHIBIDO** registrar `event.key`, `event.code`, caracteres escritos, valores de campos de texto, coordenadas absolutas de pantalla o huellas estables (Canvas/WebGL/fuentes).
  - Capturar únicamente: `Δt` (ms), `Δx`/`Δy` relativos redondeados, tipo de evento, `isTrusted`, coordenadas relativas normalizadas al *bounding box* del objetivo y conteos de foco/scroll, limitando la traza a ~150–400 eventos (`1–3 KB` codificados).
- **Web Worker cross-origin (`blob-worker.ts`):**
  - Instanciar el Worker vía `URL.createObjectURL(new Blob([...]))` y cargar `.wasm` con `fetch(url, { mode: 'cors' })` + `WebAssembly.instantiateStreaming` (con fallback a `arrayBuffer()` si el servidor no devolvió `application/wasm`).
  - Si una CSP estricta bloquea `blob:` Workers, degradar automáticamente a ejecución por *time-slicing* (`requestIdleCallback` / `setTimeout(0)`) sin congelar la UI.
- **UX sin latencia en `submit`:**
  - Pre-verificar (`/kg/verify`) en cuanto termine el PoW y exista traza mínima, guardando el token opaco y **renovándolo en segundo plano** si el usuario tarda más del TTL en completar el formulario.
  - Al producirse `submit`, calcular `form_hash` de los campos estructurales relevantes e inyectar `kg_token` y `kg_form_hash` en campos ocultos del `<form>`.

## 3. Accesibilidad WCAG 2.2 AA e Internacionalización (`i18n`)
- Encapsular `<kero-guard>` en **Shadow DOM** sin fugas CSS, con soporte automático de `prefers-color-scheme` y **`prefers-reduced-motion`**.
- Todo flujo de *step-up* debe cumplir estrictamente **WCAG 2.2 Nivel AA**:
  - **2.2.1 Tiempo ajustable:** el **Camino de Costo Accesible** (PoW extendido 2–5 s) **no** tiene ventanas de tiempo rígidas ni requiere velocidad motora; anuncia progreso con `role="status"` / `aria-live="polite"`.
  - **2.3.1 Tres destellos:** ninguna animación parpadea > 3 Hz.
  - **2.5.1 Gestos / 2.5.7 Arrastre:** cualquier micro-reto motor debe ofrecer alternativa de un solo puntero sin arrastre y un botón visible de primer nivel al camino accesible.
  - **3.3.8 Autenticación accesible** y contraste mínimo **4.5:1** en todos los textos/controles.
  - Incluir **ruta visible de recuperación ante falsos positivos**.
- **Internacionalización obligatoria (`src/i18n/`):** ningún texto visible ni etiqueta ARIA hardcodeada; mantener paridad de claves en **`es`, `en` y `pt`**.
