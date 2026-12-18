---
name: accessibility-and-hosting-check
description: >-
  Verification workflow for WCAG 2.2 AA accessibility, i18n (es/en/pt), and
  Apache 2.4 / LiteSpeed shared hosting readiness. Use whenever changing the
  web component, step-up UI, i18n strings, .htaccess, setup-check.php, or the
  shared-hosting ZIP bundle.
---

# Workflow: Accesibilidad WCAG 2.2 AA y Verificación de Hosting Compartido (`/accessibility-and-hosting-check`)

## Parte A: Checklist WCAG 2.2 Nivel AA e Internacionalización

1. **Conformidad normativa del widget y *step-up*:**
   - [ ] **2.2.1 Tiempo ajustable:** El camino accesible (PoW extendido 2–5 s) NO impone ventanas de tiempo ni requiere velocidad motora.
   - [ ] **2.3.1 Tres destellos + `prefers-reduced-motion`:** Cero animaciones > 3 Hz; modo estático funcional cuando `prefers-reduced-motion: reduce` está activo.
   - [ ] **2.5.1 Gestos / 2.5.7 Arrastre:** Todo micro-reto motor ofrece alternativa de un solo puntero sin arrastre y acceso de primer nivel al camino accesible.
   - [ ] **3.3.8 Autenticación accesible** y contraste mínimo **4.5:1** en modo claro y oscuro.
   - [ ] Gestión correcta de foco dentro del Shadow DOM (`tabindex`, `role="region"`, `role="status"`, `aria-live="polite"`).
   - [ ] Ruta visible de recuperación ante falsos positivos presente y navegable por teclado.
2. **Internacionalización (`packages/client-sdk/src/i18n/`):**
   - [ ] Cero cadenas visibles o `aria-label` hardcodeadas fuera de `i18n/`.
   - [ ] Paridad exacta de claves entre `es`, `en` y `pt`.
3. **Pruebas automatizadas y asistivas:**
   - Ejecutar `axe-core` sobre `<kero-guard>` en estados `idle`, `verifying`, `step_up`, `accessible_pow`, `error` y `recovery` (objetivo: **0 violaciones críticas/serias**).
   - Documentar pruebas manuales de **0 bloqueos** con teclado puro y tecnologías de apoyo (NVDA, JAWS, VoiceOver, Voice Control, TalkBack, Switch Access) antes de cada release.

## Parte B: Checklist de Hosting Compartido (Apache 2.4 / LiteSpeed)

1. **Auditoría de `deploy/apache/.htaccess`:**
   - [ ] `Options -Indexes` presente.
   - [ ] `AddType application/wasm .wasm` y `AddType text/javascript .js .mjs`.
   - [ ] Reglas presentes para las 4 variantes comprimidas: `.wasm.br`, `.wasm.gz`, `.js.br` y `.js.gz`, con `[E=no-gzip:1]`.
   - [ ] `Header append Vary Accept-Encoding` aplicado a **todas** las respuestas `.wasm` y `.js` (comprimidas y sin comprimir).
   - [ ] `keroguard.min.js` tiene caché corta (`max-age=300`) y solo los activos con hash (`*.<8hex>.*`) tienen `immutable`.
   - [ ] Front controller apunta a `kg/index.php` para `challenge`, `verify`, `siteverify`, `public-key` y `health`.
   - [ ] Bloqueo de `.sqlite*`, `.key`, `.pem`, `.env`, `.lock` presente como defensa en profundidad.
   - [ ] **Cero** cabeceras `COOP` o `COEP` impuestas al sitio cliente.
2. **Empaquetado y `setup-check.php`:**
   - [ ] El paquete ZIP ubica datos/claves en una carpeta **fuera de `public_html`** por defecto e instruye su ruta en la guía de cPanel/Plesk.
   - [ ] `setup-check.php` pasa lint en sintaxis retrocompatible, prueba `flock()` entre dos procesos reales y crea `.lock` tras finalizar (sin depender de `unlink(__FILE__)`).
   - [ ] Probar contra **Apache 2.4 + PHP-FPM** y **OpenLiteSpeed + LSAPI** verificando que las cabeceras HTTP reales (`Content-Type`, `Content-Encoding`, `Vary`, `Cache-Control`, `Access-Control-Allow-Origin`) coincidan con la especificación.
