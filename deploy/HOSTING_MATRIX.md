# Matriz de Entornos de Prueba — KeroGuard v2.0

| Entorno | Servidor / SAPI | Puerto / URL | Estado | Notas |
| :--- | :--- | :--- | :---: | :--- |
| **Local (Laragon Windows)** | Apache `2.4.71` + PHP `8.6.1` NTS + PHP `8.3.37` | `http://keroguard.test:8080` | **Activo y verificado** | `DocumentRoot`: `public/`, `AllowOverride All` |
| **Contenedor Apache + FPM** | `httpd:2.4-alpine` + `php:8.6-fpm-alpine` | `http://127.0.0.1:8081` | **Configurado** (`deploy/docker/docker-compose.matrix.yml`) | Listo para CI / hosts con Docker |
| **Contenedor OpenLiteSpeed** | `openlitespeed` + LSAPI | `http://127.0.0.1:8082` | **Configurado** (`deploy/docker/docker-compose.matrix.yml`) | Valida lectura de `.htaccess` en LiteSpeed |
| **Hosting Compartido Real (cPanel)** | Apache/LiteSpeed + CloudLinux LVE | Cuenta cPanel real del equipo | **Checklist listo** | Validar con `deploy/setup-check.php` + prueba `.wasm.br` |

## Comandos de Verificación HTTP (Apache 2.4 / LiteSpeed)

1. **WASM precompilado Brotli (`Accept-Encoding: br`):**
   - `Content-Type: application/wasm`
   - `Content-Encoding: br`
   - `Vary: Accept-Encoding`
   - `Cache-Control: public, max-age=31536000, immutable`
   - `Access-Control-Allow-Origin: *`
   - `Cross-Origin-Resource-Policy: cross-origin`
   - Sin `Cross-Origin-Opener-Policy` ni `Cross-Origin-Embedder-Policy`
2. **Loader sin hash (`keroguard.min.js`):**
   - `Content-Type: text/javascript`
   - `Vary: Accept-Encoding`
   - `Cache-Control: public, max-age=300, stale-while-revalidate=60`
3. **Front Controller (`/kg/health`):**
   - Sin token → `401` (`Cache-Control: no-store`, sin fuga de versión PHP)
   - Con `Authorization: Bearer <admin_key>` → `200` (`{"v":1,"status":"ok",...}`)
4. **Segunda línea de defensa `.htaccess`:**
   - Solicitar `/.env`, `/test.sqlite`, `/master.key`, `/setup-check.lock` → `403 Forbidden`.
