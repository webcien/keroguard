/**
 * Zero-dependency Node.js concurrent HTTP benchmark for local Laragon Apache 2.4 + PHP 8.6.
 * Tests:
 * 1) GET /kg/public-key (JWKS + ETag 304)
 * 2) Concurrent POST /kg/challenge across Tenant A & Tenant B
 * 3) Concurrent POST /kg/verify with real Rust WASM PoW solutions (0 HTTP 500, 0 database is locked)
 */
import http from 'node:http';
import { readFileSync } from 'node:fs';

const HOST = '127.0.0.1';
const PORT = 8080;
const VHOST = 'keroguard.test';
const ORIGIN = 'http://keroguard.test:8080';

const wasmManifest = JSON.parse(readFileSync('packages/core-wasm/dist/manifest.json', 'utf8'));
const sdkManifest = JSON.parse(readFileSync('packages/client-sdk/dist/manifest.json', 'utf8'));
const wasmBytes = new Uint8Array(readFileSync(`packages/core-wasm/dist/${wasmManifest.wasm}`));
const sdk = await import(`../../packages/client-sdk/dist/${sdkManifest.sdk}`);

function req(method, path, headers = {}, body = '') {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const buf = Buffer.from(body, 'utf8');
    const r = http.request(
      {
        host: HOST,
        port: PORT,
        path,
        method,
        headers: { Host: VHOST, ...(buf.length ? { 'Content-Length': buf.length } : {}), ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            ms: performance.now() - t0,
          }),
        );
      },
    );
    r.on('error', reject);
    if (buf.length) r.write(buf);
    r.end();
  });
}

function p95(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * 0.95))];
}

// 1. JWKS + ETag 304 check
const jwks1 = await req('GET', '/kg/public-key');
if (jwks1.status !== 200 || !jwks1.body.includes('"Ed25519"')) {
  throw new Error(`JWKS failed: ${jwks1.status} ${jwks1.body}`);
}
const etag = jwks1.headers['etag'];
const jwks304 = await req('GET', '/kg/public-key', { 'If-None-Match': etag });
if (jwks304.status !== 304) {
  throw new Error(`JWKS 304 expected, got ${jwks304.status}`);
}
console.log(`1) GET /kg/public-key -> 200 (ETag=${etag}, CC=${jwks1.headers['cache-control']}) + conditional 304 OK`);

// 2. Concurrent /kg/challenge load (60 requests, concurrency 10)
const chLatencies = [];
const challenges = [];
const chTotal = 60;
const concurrency = 10;
const tStartCh = performance.now();
let idx = 0;

async function chWorker() {
  while (idx < chTotal) {
    const my = idx++;
    const siteId = my % 2 === 0 ? 'kg_local_demo' : 'kg_local_tenant_b';
    const r = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, JSON.stringify({ v: 1, siteId, action: 'signup' }));
    if (r.status !== 200) throw new Error(`Challenge HTTP ${r.status}: ${r.body}`);
    chLatencies.push(r.ms);
    if (challenges.length < 24) {
      challenges.push({ siteId, ch: JSON.parse(r.body) });
    }
  }
}
await Promise.all(Array.from({ length: concurrency }, () => chWorker()));
const chSec = (performance.now() - tStartCh) / 1000;
console.log(`2) Concurrent /kg/challenge (${chTotal} reqs, c=${concurrency}): ${(chTotal / chSec).toFixed(1)} req/s, p95=${p95(chLatencies).toFixed(1)} ms, 0 errors`);

// 3. Pre-solve 24 real WASM challenges, then blast /kg/verify concurrently across both tenants
const verifyPayloads = [];
for (const item of challenges) {
  const solved = await sdk.solvePowTimeSliced(wasmBytes, item.ch);
  verifyPayloads.push(
    JSON.stringify({
      ...item.ch,
      siteId: item.siteId,
      action: 'signup',
      solutions: solved.solutions,
      powMs: solved.powMs,
    }),
  );
}

const vLatencies = [];
let dbLocked = 0;
const tStartV = performance.now();
await Promise.all(
  verifyPayloads.map(async (body) => {
    const r = await req('POST', '/kg/verify', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, body);
    if (r.body.includes('locked')) dbLocked++;
    if (r.status !== 200) throw new Error(`Verify HTTP ${r.status}: ${r.body}`);
    vLatencies.push(r.ms);
  }),
);
const vSec = (performance.now() - tStartV) / 1000;
console.log(`3) Concurrent /kg/verify (${verifyPayloads.length} reqs across 2 tenants): ${(verifyPayloads.length / vSec).toFixed(1)} req/s, p95=${p95(vLatencies).toFixed(1)} ms, db_locked=${dbLocked}`);
if (dbLocked > 0) process.exit(1);
