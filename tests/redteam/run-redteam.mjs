/**
 * KeroGuard Phase 5 Adversarial Red-Team Suite (`tests/redteam/run-redteam.mjs`)
 *
 * Executes live attacks against the Apache 2.4 + PHP 8.6 Hub (`http://keroguard.test:8080`):
 * 1. Direct HTTP script abuse (invalid PoW, >16 KB DoS payload, bad JSON, bad version, unauth /kg/health)
 * 2. Origin spoofing & CORS bypass attempts
 * 3. Concurrent 10-way challenge replay race (proves 0 replays)
 * 4. Zero-oracle leak verification on /kg/verify
 * 5. Cross-tenant token swap attack (Tenant A token -> Tenant B siteverify)
 * 6. Token relay / form_hash tampering attack
 * 7. Deliberate automated micro-challenge solver measuring real PoW floor cost
 */
import http from 'node:http';
import { readFileSync } from 'node:fs';

const HOST = '127.0.0.1';
const PORT = 8080;
const VHOST = 'keroguard.test';
const ORIGIN = 'http://keroguard.test:8080';
const SECRET_A = 'kg_local_dev_secret_change_me';
const SECRET_B = 'kg_local_dev_secret_change_me_b';

const wasmManifest = JSON.parse(readFileSync('packages/core-wasm/dist/manifest.json', 'utf8'));
const sdkManifest = JSON.parse(readFileSync('packages/client-sdk/dist/manifest.json', 'utf8'));
const wasmBytes = new Uint8Array(readFileSync(`packages/core-wasm/dist/${wasmManifest.wasm}`));
const sdk = await import(`../../packages/client-sdk/dist/${sdkManifest.sdk}`);

function req(method, path, headers = {}, body = '') {
  return new Promise((resolve, reject) => {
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
          }),
        );
      },
    );
    r.on('error', reject);
    if (buf.length) r.write(buf);
    r.end();
  });
}

const results = [];
function record(name, passed, detail) {
  results.push({ name, passed, detail });
  console.log(`[${passed ? 'PASS' : 'FAIL'}] ${name} — ${detail}`);
}

// 1. Direct HTTP script abuse
{
  const big = await req('POST', '/kg/verify', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, 'x'.repeat(20_000));
  const badJson = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, '{broken');
  const badVer = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, '{"v":99,"siteId":"kg_local_demo","action":"login"}');
  const unauthHealth = await req('GET', '/kg/health');

  const chR = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, '{"v":1,"siteId":"kg_local_demo","action":"login"}');
  const ch = JSON.parse(chR.body);
  const forgedPow = await req(
    'POST',
    '/kg/verify',
    { Origin: ORIGIN, 'Content-Type': 'text/plain' },
    JSON.stringify({ ...ch, siteId: 'kg_local_demo', action: 'login', solutions: Array(16).fill(9999999) }),
  );

  const ok = big.status === 413 && badJson.status === 400 && badVer.status === 400 && unauthHealth.status === 401 && forgedPow.status === 403;
  record('1. Direct HTTP Script Abuse', ok, `>16KB=${big.status}, badJSON=${badJson.status}, v99=${badVer.status}, health=${unauthHealth.status}, forgedPoW=${forgedPow.status}`);
}

// 2. Origin spoofing & CORS bypass
{
  const evilOrigins = [
    'https://evil.example',
    'http://keroguard.test:8080.evil.example',
    'null',
    'http://user:pass@keroguard.test:8080',
    'javascript:alert(1)',
  ];
  let blockedAll = true;
  let wildcardSeen = false;
  for (const evil of evilOrigins) {
    const r = await req('POST', '/kg/challenge', { Origin: evil, 'Content-Type': 'text/plain' }, '{"v":1,"siteId":"kg_local_demo","action":"login"}');
    if (r.status !== 403) blockedAll = false;
    if (r.headers['access-control-allow-origin'] === '*') wildcardSeen = true;
  }
  record('2. Origin Spoofing & CORS Bypass', blockedAll && !wildcardSeen, `all_403=${blockedAll}, wildcard_acao=${wildcardSeen}`);
}

// 3. Concurrent 10-way challenge replay race
let validTokenA = '';
let validFormHashA = '';
let validSchemaHashA = '';
{
  const chR = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, '{"v":1,"siteId":"kg_local_demo","action":"checkout"}');
  const ch = JSON.parse(chR.body);
  const solved = await sdk.solvePowTimeSliced(wasmBytes, ch);
  validSchemaHashA = await sdk.computeFormSchemaHash('checkout', ['amount', 'email']);
  validFormHashA = await sdk.computeFormHash('checkout', { amount: '100', email: 'victim@example.com' });

  const payload = JSON.stringify({
    ...ch,
    siteId: 'kg_local_demo',
    action: 'checkout',
    solutions: solved.solutions,
    powMs: solved.powMs,
    formSchemaHash: validSchemaHashA,
    formHash: validFormHashA,
  });

  const responses = await Promise.all(
    Array.from({ length: 10 }, () => req('POST', '/kg/verify', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, payload)),
  );
  const winners = responses.filter((r) => r.status === 200);
  const replays = responses.filter((r) => r.status === 409);

  if (winners.length === 1) {
    const body = JSON.parse(winners[0].body);
    validTokenA = body.token;
  }
  record('3. Concurrent 10-Way Challenge Replay', winners.length === 1 && replays.length === 9, `winners=${winners.length}, rejected_409=${replays.length}`);
}

// 4. Zero-oracle leak verification on /kg/verify (including high-risk bot trace)
{
  const chR = await req('POST', '/kg/challenge', { Origin: ORIGIN, 'Content-Type': 'text/plain' }, '{"v":1,"siteId":"kg_local_demo","action":"signup"}');
  const ch = JSON.parse(chR.body);
  const botTrace = {
    flags: 0,
    durationMs: 120,
    events: Array.from({ length: 20 }, () => ({
      type: 0, isTrusted: false, pointerType: 1, coalesced: false, dtMs: 10, dxQ: 5, dyQ: 0, relXQ8: 255, relYQ8: 255,
    })),
  };
  const solved = await sdk.solvePowTimeSliced(wasmBytes, ch, botTrace);
  const vR = await req(
    'POST',
    '/kg/verify',
    { Origin: ORIGIN, 'Content-Type': 'text/plain' },
    JSON.stringify({
      ...ch,
      siteId: 'kg_local_demo',
      action: 'signup',
      solutions: solved.solutions,
      powMs: solved.powMs,
      events: solved.encodedEvents,
      honeypotFilled: true,
      fieldCount: 4,
    }),
  );
  const parsed = JSON.parse(vR.body);
  const forbidden = ['verdict', 'class', 'riskScore', 'reasons', 'deny', 'honeypot'];
  const leaked = forbidden.filter((k) => k in parsed || vR.body.includes(`"${k}"`));
  record('4. Zero-Oracle Audit on /kg/verify', vR.status === 200 && leaked.length === 0, `status=${vR.status}, leaked_fields=${leaked.length}`);
}

// 5. Cross-Tenant Token Swap (Tenant A token verified against Tenant B secret)
{
  const swapR = await req(
    'POST',
    '/kg/siteverify',
    { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET_B}` },
    JSON.stringify({
      v: 1,
      token: validTokenA,
      expectedAction: 'checkout',
      expectedOrigin: ORIGIN,
      formHash: validFormHashA,
      formSchemaHash: validSchemaHashA,
    }),
  );
  const swapBody = JSON.parse(swapR.body);
  record('5. Cross-Tenant Token Swap', swapR.status === 200 && swapBody.valid === false, `valid=${swapBody.valid}, error=${swapBody.error}`);
}

// 6. Token Relay / form_hash Tampering (then valid consume + replay check)
{
  const tamperedHash = await sdk.computeFormHash('checkout', { amount: '9999', email: 'attacker@evil.test' });
  const relayR = await req(
    'POST',
    '/kg/siteverify',
    { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET_A}` },
    JSON.stringify({
      v: 1,
      token: validTokenA,
      expectedAction: 'checkout',
      expectedOrigin: ORIGIN,
      formHash: tamperedHash,
      formSchemaHash: validSchemaHashA,
    }),
  );
  const relayBody = JSON.parse(relayR.body);

  const legitR = await req(
    'POST',
    '/kg/siteverify',
    { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET_A}` },
    JSON.stringify({
      v: 1,
      token: validTokenA,
      expectedAction: 'checkout',
      expectedOrigin: ORIGIN,
      formHash: validFormHashA,
      formSchemaHash: validSchemaHashA,
    }),
  );
  const legitBody = JSON.parse(legitR.body);

  const replayTokenR = await req(
    'POST',
    '/kg/siteverify',
    { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET_A}` },
    JSON.stringify({
      v: 1,
      token: validTokenA,
      expectedAction: 'checkout',
      expectedOrigin: ORIGIN,
      formHash: validFormHashA,
      formSchemaHash: validSchemaHashA,
    }),
  );
  const replayTokenBody = JSON.parse(replayTokenR.body);

  const ok =
    relayBody.valid === false &&
    relayBody.error === 'form_hash_mismatch' &&
    legitBody.valid === true &&
    replayTokenBody.valid === false &&
    replayTokenBody.error === 'token_spent';

  record('6. Token Relay (form_hash) & Single-Use Token', ok, `relay=${relayBody.error}, legit=${legitBody.valid}, replay=${replayTokenBody.error}`);
}

// 7. Deliberate Automated Micro-Challenge Solver Cost-Floor Measurement
{
  // Measures real computational cost floor when an attacker automates both PoW (d=10) + chained step-up PoW (d=12)
  const sampleBase = {
    v: 1, cid: 'redteam_floor_1', kid: '2026-12', salt: '11223344556677889900aabbccddeeff',
    profile: 'blake2b_k16', k: 16, d: 10, m: 0, t: 0, iat: 1800000000, exp: 1800000120, mac: 'x',
  };
  const sampleStepUp = { ...sampleBase, cid: 'redteam_floor_2', d: 12 };
  const s1 = await sdk.solvePowTimeSliced(wasmBytes, sampleBase);
  const s2 = await sdk.solvePowTimeSliced(wasmBytes, sampleStepUp);
  const totalHashes = s1.solutions.reduce((a, b) => a + b + 1, 0) + s2.solutions.reduce((a, b) => a + b + 1, 0);
  const totalMs = s1.powMs + s2.powMs;
  record(
    '7. Automated Solver Real Cost Floor (d=10 -> d=12)',
    totalHashes > 10_000,
    `base_d10=${s1.powMs}ms, chained_d12=${s2.powMs}ms, total=${totalMs}ms, blake2b_evals=${totalHashes}`,
  );
}

const failed = results.filter((r) => !r.passed);
console.log(`\nRED-TEAM SUMMARY: ${results.length - failed.length}/${results.length} passed.`);
if (failed.length > 0) process.exit(1);
