# Guías de Despliegue en 5 Minutos — **KeroGuard v1.0.0**

> **Regla crítica de seguridad (Invariante 5):** Coloca **SIEMPRE** `keroguard-data/` (clave maestra `master.key` con `chmod 0600` y archivos `.sqlite`) y `keroguard-core/` **fuera de `public_html`** (ej. `/home/usuario/keroguard-data/`).

---

## 1. Hosting Compartido cPanel (Paquete ZIP «Subir por FTP y Listo»)

1. Descarga **`keroguard-shared-hosting-v1.0.0.zip`** (generado con `node scripts/build-release.mjs`).
2. En **cPanel → MultiPHP Manager**, selecciona **PHP 8.6** para el dominio/subdominio del Hub (ej. `verify.tudominio.com`). Verifica en **Select PHP Version** que estén activas `sodium`, `json` y `pdo_sqlite`.
3. Sube y descomprime el ZIP en tu directorio raíz de cuenta (`/home/usuario/`):
   - `/home/usuario/keroguard-core/` *(código PHP 8.6 sin Composer obligatorio)*
   - `/home/usuario/keroguard-data/` *(permisos `0700`; `master.key` se genera automáticamente con `0600`)*
   - `/home/usuario/public_html/` *(o subdominio `verify.tudominio.com/`: `.htaccess`, `kg/index.php`, `kg/admin.php`, `assets/*`, `setup-check.php`)*
4. Define `KEROGUARD_SETUP_TOKEN` (temporalmente en `.htaccess` o entorno) y abre `https://verify.tudominio.com/setup-check.php?token=TU_TOKEN`:
   - Confirmará PHP ≥ 8.6, `ext-sodium`, `ext-pdo_sqlite`, escritura fuera de `public_html` y prueba real multi-proceso de `flock()`.
   - Tras ejecutarse, crea automáticamente **`setup-check.lock`** (deshabilitándose con HTTP `410`). Elimina `setup-check.php` al terminar.
5. Verifica cabeceras HTTP de producción:
   ```bash
   curl -I -H "Accept-Encoding: br" https://verify.tudominio.com/assets/core.<hash>.wasm
   # Esperado: Content-Type: application/wasm · Content-Encoding: br · Vary: Accept-Encoding · immutable
   ```

---

## 2. Plesk y DirectAdmin (Apache 2.4 / LiteSpeed)

- **Plesk:** *Dominios → Configuración de PHP → Versión PHP 8.6 (FPM servido por Apache o nginx+Apache)*; ubica `keroguard-core/` y `keroguard-data/` en `/var/www/vhosts/tudominio.com/` (un nivel arriba de `httpdocs/`).
- **DirectAdmin:** *Domain Setup → PHP Version Selector → PHP 8.6*; ubica `keroguard-core/` y `keroguard-data/` en `/home/usuario/domains/tudominio.com/` (fuera de `public_html/`).
- **LiteSpeed / OpenLiteSpeed:** Lee directamente `deploy/apache/.htaccess` (incluidas las 4 variantes `.wasm.br/.gz`, `.js.br/.gz`, `Vary: Accept-Encoding` y reenvío de `Authorization`).

---

## 3. WordPress (Sitios Clientes en PHP 8.3, 8.4, 8.5 o 8.6)

El plugin de WordPress requiere **PHP ≥ 8.3** y se conecta por HTTPS al Hub en PHP 8.6 (sin exigir actualizar tu WordPress a PHP 8.6):

1. En **WP Admin → Plugins → Añadir nuevo → Subir plugin**, sube **`keroguard-wordpress-v1.0.0.zip`** y actívalo.
2. En `wp-config.php`, define el secreto fuera de la base de datos (recomendado):
   ```php
   define('KEROGUARD_SITE_SECRET', 'tu_site_secret_generado_en_el_hub');
   ```
3. En **Ajustes → KeroGuard**, ingresa:
   - **URL del Hub:** `https://verify.tudominio.com`
   - **Site ID:** `kg_tu_sitio`
   - **URL del SDK y WASM:** `https://verify.tudominio.com/assets/sdk.<hash>.js` y `core.<hash>.wasm`
4. Selecciona los formularios protegidos (**Login**, **Comentarios**, **Contact Form 7**). Login permanece siempre en `failClosed` por defecto; comentarios y CF7 permiten `failOpen` opcional.

---

## 4. Composer / Laravel / Node.js / Python

- **Núcleo PHP 8.6:** `composer require keroguard/server-php:^1.0`
- **Conector HTTP + verificador offline `v4.public` (PHP 8.3+):** `composer require keroguard/php-client:^1.0`
- **Middleware Laravel/PSR-15 (PHP 8.3+):** `composer require keroguard/laravel-middleware:^1.0`
- **Node.js / Python:** ver clientes de referencia sin dependencias en `packages/connectors/examples/node/siteverify.mjs` y `packages/connectors/examples/python/siteverify.py`.

---

## 5. Desarrollo Local (Laragon + VirtualHost)

Ver [AGENTS.md](../AGENTS.md) (sección 4):
- VirtualHost Apache 2.4: `http://keroguard.test:8080` (`DocumentRoot` en `public/`).
- Demo interactiva WCAG 2.2 AA: `http://keroguard.test:8080/demo.html`.
- Datos locales fuera de `public/`: `keroguard-data/` (excluido en `.gitignore`).
