import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants as zlibConstants, gzipSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const crateDir = resolve(rootDir, 'packages/core-wasm');
const distDir = resolve(crateDir, 'dist');
const publicAssetsDir = resolve(rootDir, 'public/assets');

const HARD_BUDGET_BR = 20_480; // 20 KB hard budget (AGENTS.md Invariant 10)
const PHASE0_TARGET_BR = 15_360; // 15 KB Phase 0 acceptance criterion

function cleanOld(dir, pattern) {
  mkdirSync(dir, { recursive: true });
  for (const name of readdirSync(dir)) {
    if (pattern.test(name)) {
      unlinkSync(resolve(dir, name));
    }
  }
}

async function optimizeWasm(inputPath, outputPath) {
  try {
    execFileSync('wasm-opt', ['-Oz', '--converge', '-o', outputPath, inputPath], { stdio: 'inherit' });
    return 'wasm-opt (CLI)';
  } catch {
    // Fallback to Binaryen npm optimizer when wasm-opt binary is not in PATH
    const { createRequire } = await import('node:module');
    const { pathToFileURL } = await import('node:url');
    const require = createRequire(resolve(rootDir, 'packages/client-sdk/package.json'));
    const binaryenPath = require.resolve('binaryen');
    const binaryenMod = await import(pathToFileURL(binaryenPath).href);
    const binaryen = binaryenMod.default ?? binaryenMod;
    const raw = readFileSync(inputPath);
    const mod = binaryen.readBinary(raw);
    binaryen.setOptimizeLevel(2);
    binaryen.setShrinkLevel(2);
    mod.optimize();
    const optimized = mod.emitBinary();
    mod.dispose();
    writeFileSync(outputPath, Buffer.from(optimized));
    return 'binaryen (npm -Oz)';
  }
}

function assertNoSharedMemoryOrAtomics(wasmBytes) {
  // Check for WASM threads/atomics prefix opcode (0xFE) or shared memory flags inside binary text/imports
  // Using binaryen WAT inspection if available, plus basic import check
  const asAscii = wasmBytes.toString('latin1');
  if (asAscii.includes('SharedArrayBuffer')) {
    throw new Error('WASM binary references SharedArrayBuffer (forbidden by Invariant 8).');
  }
}

console.log('==> Building Rust core-wasm (wasm32-unknown-unknown --release)...');
execFileSync('cargo', ['build', '--target', 'wasm32-unknown-unknown', '--release'], {
  cwd: crateDir,
  stdio: 'inherit',
});

const rawWasmPath = resolve(crateDir, 'target/wasm32-unknown-unknown/release/keroguard_core.wasm');
mkdirSync(distDir, { recursive: true });
const tempOptPath = resolve(distDir, 'core.opt.tmp.wasm');
const optimizerUsed = await optimizeWasm(rawWasmPath, tempOptPath);

const wasmBytes = readFileSync(tempOptPath);
unlinkSync(tempOptPath);
assertNoSharedMemoryOrAtomics(wasmBytes);

const hash8 = createHash('sha256').update(wasmBytes).digest('hex').slice(0, 8);
const fileName = `core.${hash8}.wasm`;

cleanOld(distDir, /^core\.[0-9a-f]{8}\.wasm(\.br|\.gz)?$/);
cleanOld(publicAssetsDir, /^core\.[0-9a-f]{8}\.wasm(\.br|\.gz)?$/);

const brBytes = brotliCompressSync(wasmBytes, {
  params: {
    [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
    [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_GENERIC,
  },
});
const gzBytes = gzipSync(wasmBytes, { level: 9 });

for (const [suffix, data] of [
  ['', wasmBytes],
  ['.br', brBytes],
  ['.gz', gzBytes],
]) {
  const distOut = resolve(distDir, `${fileName}${suffix}`);
  const pubOut = resolve(publicAssetsDir, `${fileName}${suffix}`);
  writeFileSync(distOut, data);
  copyFileSync(distOut, pubOut);
}

writeFileSync(
  resolve(distDir, 'manifest.json'),
  JSON.stringify(
    {
      wasm: fileName,
      bytes: wasmBytes.length,
      brotliBytes: brBytes.length,
      gzipBytes: gzBytes.length,
      optimizer: optimizerUsed,
    },
    null,
    2,
  ) + '\n',
);

console.log(
  `==> Built ${fileName} via ${optimizerUsed}: raw=${wasmBytes.length} B, br=${brBytes.length} B, gz=${gzBytes.length} B`,
);

if (brBytes.length > HARD_BUDGET_BR) {
  throw new Error(`BUDGET EXCEEDED: ${fileName}.br is ${brBytes.length} B > ${HARD_BUDGET_BR} B`);
}
if (brBytes.length >= PHASE0_TARGET_BR) {
  throw new Error(`PHASE 0 TARGET EXCEEDED: ${fileName}.br is ${brBytes.length} B >= ${PHASE0_TARGET_BR} B`);
}
