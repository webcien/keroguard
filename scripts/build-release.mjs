/**
 * Builds official KeroGuard v1.0.0 release ZIP artifacts:
 * 1) `keroguard-shared-hosting-v1.0.0.zip` (FTP-ready: public_html/ + keroguard-core/ + keroguard-data/ outside webroot)
 * 2) `keroguard-wordpress-v1.0.0.zip` (WP Admin -> Plugins -> Upload Plugin, PHP 8.3+)
 * 3) `release-checksums-sha256.txt`
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION = '1.0.0';
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const outDir = resolve(rootDir, 'deploy/shared-hosting-bundle/dist');
const stageDir = resolve(outDir, '.stage');

rmSync(outDir, { recursive: true, force: true });
mkdirSync(stageDir, { recursive: true });

function zipDirectory(sourceDir, zipOutPath) {
  if (process.platform === 'win32') {
    execFileSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `Compress-Archive -Path '${sourceDir}\\*' -DestinationPath '${zipOutPath}' -Force`,
      ],
      { stdio: 'inherit' },
    );
  } else {
    execFileSync('zip', ['-r', '-q', zipOutPath, '.'], { cwd: sourceDir, stdio: 'inherit' });
  }
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

// ---------------------------------------------------------------------------
// 1. Shared-Hosting FTP Bundle (`keroguard-shared-hosting-v1.0.0.zip`)
// ---------------------------------------------------------------------------
const shStage = resolve(stageDir, 'shared-hosting');
const shPublic = resolve(shStage, 'public_html');
const shVh = resolve(shPublic, 'kg');
const shAssets = resolve(shPublic, 'assets');
const shCore = resolve(shStage, 'keroguard-core');
const shData = resolve(shStage, 'keroguard-data');

mkdirSync(shVh, { recursive: true });
mkdirSync(shAssets, { recursive: true });
mkdirSync(shCore, { recursive: true });
mkdirSync(shData, { recursive: true });

// Public webroot files
copyFileSync(resolve(rootDir, 'deploy/apache/.htaccess'), resolve(shPublic, '.htaccess'));
copyFileSync(resolve(rootDir, 'deploy/setup-check.php'), resolve(shPublic, 'setup-check.php'));
copyFileSync(resolve(rootDir, 'public/kg/index.php'), resolve(shVh, 'index.php'));
copyFileSync(resolve(rootDir, 'public/kg/admin.php'), resolve(shVh, 'admin.php'));

// Compiled WASM + SDK assets (.wasm/.js + .br + .gz)
for (const dir of [resolve(rootDir, 'packages/core-wasm/dist'), resolve(rootDir, 'packages/client-sdk/dist')]) {
  for (const name of readdirSync(dir)) {
    if (/\.(wasm|js)(\.br|\.gz)?$/.test(name)) {
      copyFileSync(resolve(dir, name), resolve(shAssets, name));
    }
  }
}

// Core PHP 8.6 library + zero-Composer PSR-4 autoloader (lives OUTSIDE public_html)
cpSync(resolve(rootDir, 'packages/server-php/src'), resolve(shCore, 'src'), { recursive: true });
writeFileSync(
  resolve(shCore, 'autoload.php'),
  `<?php
declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    $prefix = 'KeroGuard\\\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\\\', DIRECTORY_SEPARATOR, substr($class, strlen($prefix)));
    $file = __DIR__ . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});
`,
);

// Protected data folder (MUST live outside public_html)
writeFileSync(
  resolve(shData, '.htaccess'),
  "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n",
);
writeFileSync(
  resolve(shStage, 'INSTALL.txt'),
  `KeroGuard v${VERSION} — Paquete de Hosting Compartido (Apache 2.4 / LiteSpeed + PHP 8.6)\n\n` +
    `1. Coloca keroguard-core/ y keroguard-data/ FUERA de public_html (ej. /home/usuario/).\n` +
    `2. Sube el contenido de public_html/ a tu DocumentRoot (o subdominio del Hub).\n` +
    `3. Activa PHP 8.6+ con sodium, json y pdo_sqlite en cPanel / Plesk / DirectAdmin.\n` +
    `4. Define KEROGUARD_SETUP_TOKEN y ejecuta setup-check.php?token=... (se bloquea con .lock).\n` +
    `5. Consulta docs/DEPLOYMENT_GUIDES.md para configurar tenants y WordPress.\n`,
);

const shZip = resolve(outDir, `keroguard-shared-hosting-v${VERSION}.zip`);
zipDirectory(shStage, shZip);

// ---------------------------------------------------------------------------
// 2. WordPress Plugin Bundle (`keroguard-wordpress-v1.0.0.zip`, PHP 8.3+)
// ---------------------------------------------------------------------------
const wpStage = resolve(stageDir, 'wp');
const wpPluginDir = resolve(wpStage, 'keroguard');
mkdirSync(wpPluginDir, { recursive: true });
cpSync(resolve(rootDir, 'packages/connectors/wordpress-plugin'), wpPluginDir, { recursive: true });

const wpZip = resolve(outDir, `keroguard-wordpress-v${VERSION}.zip`);
zipDirectory(wpStage, wpZip);

// Clean temporary stage directory
rmSync(stageDir, { recursive: true, force: true });

// ---------------------------------------------------------------------------
// 3. SHA-256 Checksums + Sync to website/downloads/ for direct keroguard.com downloads
// ---------------------------------------------------------------------------
const artifacts = [
  `keroguard-shared-hosting-v${VERSION}.zip`,
  `keroguard-wordpress-v${VERSION}.zip`,
];
const lines = artifacts.map((name) => `${sha256File(resolve(outDir, name))}  ${name}`);
writeFileSync(resolve(outDir, 'release-checksums-sha256.txt'), lines.join('\n') + '\n');

const webDownloadsDir = resolve(rootDir, 'website/downloads');
mkdirSync(webDownloadsDir, { recursive: true });
for (const name of [...artifacts, 'release-checksums-sha256.txt']) {
  copyFileSync(resolve(outDir, name), resolve(webDownloadsDir, name));
}

for (const name of artifacts) {
  const bytes = readFileSync(resolve(outDir, name)).length;
  console.log(`==> Packaged ${name}: ${(bytes / 1024).toFixed(2)} KB`);
}
console.log('==> Wrote release-checksums-sha256.txt and synced website/downloads/');
