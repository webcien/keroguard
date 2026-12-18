import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants as zlibConstants, gzipSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const sdkDir = resolve(rootDir, 'packages/client-sdk');
const distDir = resolve(sdkDir, 'dist');
const publicAssetsDir = resolve(rootDir, 'public/assets');

const HARD_BUDGET_BR = 10_240; // 10 KB combined Brotli budget (AGENTS.md Invariant 10)

const require = createRequire(resolve(sdkDir, 'package.json'));
const { rolldown } = require('rolldown');

function cleanOld(dir, pattern) {
  mkdirSync(dir, { recursive: true });
  for (const name of readdirSync(dir)) {
    if (pattern.test(name)) {
      unlinkSync(resolve(dir, name));
    }
  }
}

function writeCompressed(fileName, contentBuf) {
  const brBytes = brotliCompressSync(contentBuf, {
    params: {
      [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
      [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
    },
  });
  const gzBytes = gzipSync(contentBuf, { level: 9 });

  for (const [suffix, data] of [
    ['', contentBuf],
    ['.br', brBytes],
    ['.gz', gzBytes],
  ]) {
    const distOut = resolve(distDir, `${fileName}${suffix}`);
    const pubOut = resolve(publicAssetsDir, `${fileName}${suffix}`);
    writeFileSync(distOut, data);
    copyFileSync(distOut, pubOut);
  }

  return { raw: contentBuf.length, br: brBytes.length, gz: gzBytes.length };
}

async function bundleSingle(entryRel, format, name) {
  const bundle = await rolldown({
    input: resolve(sdkDir, entryRel),
    platform: 'browser',
    transform: {
      target: 'es2022',
    },
  });
  const outputOptions = {
    format,
    minify: true,
    ...(name ? { name } : {}),
  };
  const { output } = await bundle.generate(outputOptions);
  await bundle.close();
  const chunk = output.find((item) => item.type === 'chunk');
  if (!chunk) {
    throw new Error(`No JS chunk produced for ${entryRel}`);
  }
  return Buffer.from(chunk.code, 'utf8');
}

// Check 0 runtime dependencies
const pkgJson = JSON.parse(readFileSync(resolve(sdkDir, 'package.json'), 'utf8'));
if (pkgJson.dependencies && Object.keys(pkgJson.dependencies).length > 0) {
  throw new Error('packages/client-sdk MUST have 0 runtime dependencies.');
}

cleanOld(distDir, /^(keroguard\.min\.js|sdk\.[0-9a-f]{8}\.js)(\.br|\.gz)?$/);
cleanOld(publicAssetsDir, /^(keroguard\.min\.js|sdk\.[0-9a-f]{8}\.js)(\.br|\.gz)?$/);

const loaderBuf = await bundleSingle('src/loader.ts', 'iife', 'KeroGuardLoader');
const sdkBuf = await bundleSingle('src/index.ts', 'es');
const sdkHash = createHash('sha256').update(sdkBuf).digest('hex').slice(0, 8);
const sdkFileName = `sdk.${sdkHash}.js`;

const loaderSizes = writeCompressed('keroguard.min.js', loaderBuf);
const sdkSizes = writeCompressed(sdkFileName, sdkBuf);
const totalBr = loaderSizes.br + sdkSizes.br;

writeFileSync(
  resolve(distDir, 'manifest.json'),
  JSON.stringify(
    {
      loader: 'keroguard.min.js',
      sdk: sdkFileName,
      loaderBytes: loaderSizes,
      sdkBytes: sdkSizes,
      totalBrotliBytes: totalBr,
    },
    null,
    2,
  ) + '\n',
);

console.log(`==> Built keroguard.min.js: raw=${loaderSizes.raw} B, br=${loaderSizes.br} B, gz=${loaderSizes.gz} B`);
console.log(`==> Built ${sdkFileName}: raw=${sdkSizes.raw} B, br=${sdkSizes.br} B, gz=${sdkSizes.gz} B`);
console.log(`==> Combined SDK Brotli size: ${totalBr} B / ${HARD_BUDGET_BR} B`);

if (totalBr > HARD_BUDGET_BR) {
  throw new Error(`BUDGET EXCEEDED: combined SDK Brotli is ${totalBr} B > ${HARD_BUDGET_BR} B`);
}
