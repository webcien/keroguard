# Protocolo de Pruebas Manuales de Accesibilidad (WCAG 2.2 Nivel AA)

> **Criterio de salida obligatorio (`PLAN_DESARROLLO_KEROGUARD.md` Fase 3 & `/accessibility-and-hosting-check`):**  
> **0 bloqueos** en todas las tecnologías de apoyo listadas y **0 violaciones críticas/serias** en `axe-core` antes de cada release.

---

## 1. Matriz de Tecnologías de Apoyo Obligatorias

| Tecnología de Apoyo | Plataforma / Navegador | Flujo a verificar | Criterio de paso |
| :--- | :--- | :--- | :--- |
| **Teclado puro (`Tab` / `Shift+Tab` / `Enter` / `Space`)** | Desktop (Chrome, Firefox, Edge) | Foco entra al Shadow DOM de `<kero-guard>`, opera botón accesible, `single_tap_target`, `step_slider_buttons` y ruta de recuperación. | Foco visible (`outline: 2px`), orden lógico, 0 trampas de teclado, 0 bloqueos. |
| **NVDA + Firefox** | Windows 10/11 | Anuncio de `role="region"` (`aria-label` localizado), actualizaciones `role="status" aria-live="polite"` durante PoW y `accessible_pow`, botones de micro-reto y recuperación. | Anuncio claro en `es`/`en`/`pt`, 0 cadenas hardcodeadas, envío exitoso. |
| **JAWS + Chrome** | Windows 10/11 | Modo cursor virtual y modo formularios dentro de Shadow DOM; activación del Camino de Costo Accesible sin ventanas de tiempo. | Operable al 100%, 0 bloqueos. |
| **VoiceOver** | macOS (Safari) e iOS (Safari) | Navegación por rotor y gestos táctiles sobre `<kero-guard>`, objetivos táctiles ≥ 44×44 px, modo claro y oscuro. | Lectura precisa, contraste ≥ 4.5:1, 0 bloqueos. |
| **Voice Control** | macOS / iOS | Activación por nombre visible de «Usar verificación accesible sin límite de tiempo», «Aumentar valor», «Confirmar selección» y «¿Tienes problemas para verificar?». | Todos los nombres accesibles coinciden con las etiquetas visibles (WCAG 2.5.3). |
| **TalkBack** | Android (Chrome) | Exploración táctil en `step_up` y `recovery`; confirmación de `accessible_pow` sin tiempo límite. | 0 gestos complejos ni arrastre requerido (WCAG 2.5.1 / 2.5.7). |
| **Switch Access** | Android / iOS / Desktop | Escaneo secuencial de controles interactivos en `step_up` (`accessible_pow`, `single_tap_target`, `step_slider_buttons`) y `recovery`. | Activación completa con un solo interruptor sin presión temporal (WCAG 2.2.1). |

---

## 2. Verificación de Criterios WCAG 2.2 AA Cubiertos por Diseño

- **2.2.1 Tiempo ajustable:** El Camino de Costo Accesible (`accessible_pow`) ejecuta un PoW extendido en segundo plano **sin temporizadores ni cuentas regresivas** (`exp` generoso de 300 s en el ticket encadenado).
- **2.3.1 Tres destellos + `prefers-reduced-motion`:** Cero animaciones > 3 Hz; `@media (prefers-reduced-motion: reduce)` desactiva transiciones y animaciones.
- **2.5.1 Gestos del puntero / 2.5.7 Movimientos de arrastre:** Las variantes rotativas (`single_tap_target` y `step_slider_buttons`) operan 100% mediante clics/toques simples o teclado (`−`/`+` + Confirmar), sin ningún arrastre.
- **3.3.8 Autenticación accesible y Contraste ≥ 4.5:1:** Sin acertijos cognitivos ni pruebas de memoria; contraste verificado en temas claro (`#111827` / `#ffffff` = 17.7:1, `#ffffff` / `#1d4ed8` = 6.7:1) y oscuro (`#f9fafb` / `#111827` = 17.7:1, `#0f172a` / `#93c5fd` = 10.6:1).
- **Ruta de recuperación ante falsos positivos:** Botón siempre visible y navegable por teclado (`recovery-url` + evento `kg-recovery` para enlazar con enlace mágico por correo o WebAuthn/Passkey).

## 3. Cómo ejecutar pruebas manuales locales
1. Abrir `http://keroguard.test:8080/demo.html` (Laragon Apache 2.4 + PHP 8.6).
2. Alternar idiomas (`es`/`en`/`pt`), modo claro/oscuro y pulsar **Previsualizar Step-Up** para recorrer todos los estados con lector de pantalla o teclado puro.
3. Ejecutar la suite automatizada `axe-core` en cada cambio: `cd packages/client-sdk && npm test`.
