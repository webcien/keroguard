---
name: implement-feature
description: >-
  Standard end-to-end development workflow for implementing any feature, module,
  or roadmap task in KeroGuard. Use whenever adding or modifying production code
  across server-php (PHP 8.6+), connectors (PHP 8.3+), core-wasm (Rust), or
  client-sdk (TypeScript).
---

# Workflow: Implementar Funcionalidad en KeroGuard (`/implement-feature`)

Ejecuta estos pasos en orden estricto para evitar desvíos arquitectónicos o pérdida de calidad.

## Paso 1: Alinear con el Plan y la Constitución
1. Verifica en [PLAN_DESARROLLO_KEROGUARD.md](../../../PLAN_DESARROLLO_KEROGUARD.md) a qué **Fase** y **criterio de aceptación** corresponde la tarea.
2. Revisa los **10 Invariantes No Negociables** en [AGENTS.md](../../../AGENTS.md). Si la tarea contradice alguno, **detente y consulta al usuario** antes de programar.
3. Lee la(s) regla(s) de dominio aplicables en `.agents/rules/`:
   - `packages/server-php/` → `php-core-86.md`
   - `packages/connectors/` o `deploy/setup-check.php` → `connectors-php83.md`
   - `packages/core-wasm/` → `rust-wasm.md`
   - `packages/client-sdk/` → `client-sdk-ts.md`
   - Criptografía, HTTP, CORS, `.htaccess` o storage → `security-crypto-apache.md`

## Paso 2: Verificar Fronteras entre Lenguajes
1. Comprueba si el cambio afecta un contrato compartido (PoW, códec delta+varint, PASETO v4, `form_hash`, esquemas JSON `/kg/*`).
2. Si cruza fronteras entre Rust, TypeScript y PHP, ejecuta también el workflow [cross-lang-test-vectors](../cross-lang-test-vectors/SKILL.md) **antes** de dar el código por cerrado.
3. Verifica la frontera de versión PHP:
   - ¿El archivo está en `packages/server-php/`? → PHP 8.6+ estricto, 1 clase/archivo PSR-4.
   - ¿El archivo está en `packages/connectors/`? → PHP 8.3+ estricto (cero sintaxis de PHP 8.4/8.5/8.6).
   - ¿El archivo es `deploy/setup-check.php`? → Sintaxis retrocompatible PHP 7.4+.

## Paso 3: Implementación Limpia y Acotada
1. Mantén cambios pequeños, cohesivos y sin dependencias externas en runtime.
2. No mezcles lógica de detección en el cliente: toda extracción de características y puntuación reside en `packages/server-php/src/Engine/`.
3. Redacta secretos en `__debugInfo()` y evita exponer veredictos o puntuaciones en `/kg/verify`.
4. Si añades textos visibles o etiquetas ARIA en el cliente, actualiza simultáneamente `es`, `en` y `pt` en `packages/client-sdk/src/i18n/`.

## Paso 4: Puertas de Verificación Obligatorias
1. Ejecuta el workflow [build-and-verify-budgets](../build-and-verify-budgets/SKILL.md) para los paquetes tocados.
2. Si el cambio toca criptografía, endpoints HTTP, CORS, almacenamiento o scoring, ejecuta obligatoriamente [security-audit-change](../security-audit-change/SKILL.md).
3. Si el cambio toca UI del widget, micro-desafíos, `.htaccess` o `setup-check.php`, ejecuta [accessibility-and-hosting-check](../accessibility-and-hosting-check/SKILL.md).
4. Reporta al usuario: archivos modificados, comandos ejecutados con su resultado real y cualquier riesgo o deuda detectada.
