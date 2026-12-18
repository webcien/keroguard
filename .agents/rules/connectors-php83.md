---
trigger: model_decision
description: Reglas estrictas de compatibilidad PHP 8.3+ para conectores clientes (WordPress, Laravel, PHP Vanilla) en packages/connectors/ y sintaxis retrocompatible para deploy/setup-check.php.
---

# Reglas de Dominio: Conectores PHP 8.3+ y `setup-check.php`

## 1. Frontera estricta de PHP 8.3+ (`packages/connectors/*`)
- Los conectores clientes (`php-client`, `wordpress-plugin`, `laravel-middleware`) se instalan en los sitios protegidos, que frecuentemente ejecutan PHP 8.3, 8.4 u 8.5. Por ello **DEBEN compilar y pasar pruebas en PHP 8.3 mínimo**.
- **Sintaxis PROHIBIDA en `packages/connectors/*`:**
  - Operador pipe `|>` (PHP 8.5+)
  - Aplicación Parcial de Funciones `?` / `...` en llamadas parciales (PHP 8.6+)
  - `\Time\Duration` (PHP 8.6+)
  - `clamp()` nativo sin helper local (PHP 8.6+)
  - `Uri\WhatWg\Url` / `Uri\Rfc3986\Uri` (PHP 8.5+)
  - `clone($obj, [...])` (PHP 8.5+)
  - Property hooks / visibilidad asimétrica (PHP 8.4+)
  - Valores por defecto en propiedades `readonly` (PHP 8.6+)
- Usar `declare(strict_types=1);` y tipado estricto compatible con PHP 8.3.

## 2. Contrato de integración con el Hub (`/kg/siteverify` y `v4.public`)
- Toda llamada HTTP a `/kg/siteverify` debe:
  - Enviar `Authorization: Bearer <site_secret>` por HTTPS.
  - Enviar `{ token, expectedAction, expectedOrigin, formHash }` con un **timeout estricto de `1500 ms`** (`connect_timeout <= 800 ms`).
  - Aplicar la política **`failOpen` / `failClosed` configurada POR ACCIÓN** (por defecto: `failClosed` en `login`, `signup`, `checkout`, `password_reset`; `failOpen` opcional en `comment`, `contact`).
  - Manejar explícitamente los 4 veredictos del servidor: `allow`, `step_up`, `honeypot` (fingir éxito silenciosamente en servidor sin guardar/notificar) y `deny`.
- Si se usa verificación local sin red (`PASETO v4.public`), validar firma Ed25519 con la clave pública cacheada del JWKS (`/kg/public-key`), verificar `exp`, `site_id`, `action`, `origin_hash`, `form_hash` y gestionar una caché corta local de `jti` consumidos.

## 3. Reglas específicas para el Plugin de WordPress (`packages/connectors/wordpress-plugin/`)
- Usar las APIs nativas de WordPress: `wp_remote_post()`, `wp_enqueue_script()`, `sanitize_text_field()`, `esc_attr()`, `esc_html()`, nonces en formularios de ajustes y capacidades (`manage_options`).
- Nunca almacenar `site_secret` en opciones expuestas al frontend ni imprimirlo en HTML/JS; ofrecer soporte para definirlo vía constante en `wp-config.php` (`KEROGUARD_SITE_SECRET`).
- Soportar ganchos de formularios prioritarios: `wp_login`, `register_form`, `comment_form`, Contact Form 7 y WPForms, con degradación limpia si el plugin de formularios no está activo.

## 4. Regla especial para `deploy/setup-check.php`
- Escribir `setup-check.php` con **sintaxis PHP básica retrocompatible (compatible desde PHP 7.4)** para que jamás arroje un *Parse Error* en un hosting donde todavía no han activado PHP 8.6; debe mostrar un diagnóstico claro indicando cómo habilitar PHP 8.6 en cPanel/Plesk.
- Verificar en tiempo real: versión PHP ≥ 8.6, `ext-sodium`, `ext-json`, `ext-pdo_sqlite`, escritura fuera de `public_html`, **prueba real de bloqueo `flock()` entre dos procesos/handles** y disponibilidad de cabeceras `.htaccess`.
- **Nunca depender de `unlink(__FILE__)` para desactivarse:** exigir un token de instalación de un solo uso y escribir un archivo `.lock` que deshabilite el script inmediatamente tras completarse.
