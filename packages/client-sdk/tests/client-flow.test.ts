import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { init, solvePowTimeSliced } from '../src/index.ts';
import type { PowChallenge } from '../src/index.ts';

describe('SDK PoW WASM execution and pre-verification flow', () => {
  it('solves both blake2b_k16 and argon2id_lite using compiled Rust WASM', async () => {
    const manifestPath = resolve(process.cwd(), '../core-wasm/dist/manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { wasm: string };
    const wasmBytes = new Uint8Array(readFileSync(resolve(process.cwd(), '../core-wasm/dist', manifest.wasm)));

    const b2Challenge: PowChallenge = {
      v: 1,
      cid: 'sdk_test_b2',
      kid: '2026-12',
      salt: '00112233445566778899aabbccddeeff',
      profile: 'blake2b_k16',
      k: 16,
      d: 8,
      m: 0,
      t: 0,
      iat: 1800000000,
      exp: 1800000120,
      mac: 'dummy',
    };
    const b2Sol = await solvePowTimeSliced(wasmBytes, b2Challenge);
    expect(b2Sol.solutions).toHaveLength(16);

    const a2Challenge: PowChallenge = {
      ...b2Challenge,
      cid: 'sdk_test_a2',
      profile: 'argon2id_lite',
      k: 1,
      d: 3,
      m: 1024,
      t: 1,
    };
    const a2Sol = await solvePowTimeSliced(wasmBytes, a2Challenge);
    expect(a2Sol.solutions).toHaveLength(1);
    expect(a2Sol.solutions[0]).toBeGreaterThanOrEqual(0);
  });

  it('completes preverify flow and caches opaque token', async () => {
    const now = Math.floor(Date.now() / 1000);
    const mockFetch = vi.fn<typeof fetch>(async (url) => {
      const target = String(url);
      if (target.endsWith('/kg/challenge')) {
        return new Response(
          JSON.stringify({
            v: 1,
            cid: 'cid_mock',
            kid: '2026-12',
            salt: '00112233445566778899aabbccddeeff',
            profile: 'blake2b_k16',
            k: 16,
            d: 8,
            m: 0,
            t: 0,
            iat: now,
            exp: now + 120,
            mac: 'mac_mock',
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ v: 1, status: 'ready', token: 'v4.local.opaque.footer', exp: now + 120 }),
        { status: 200 },
      );
    });

    const handle = init({
      hubUrl: 'http://keroguard.test:8080',
      siteId: 'kg_site_a',
      action: 'signup',
      fetchImpl: mockFetch,
      solvePowImpl: async () => ({ solutions: Array(16).fill(1), powMs: 42 }),
    });

    const ready = await handle.preverify('schema_abc', false);
    expect(ready.token).toBe('v4.local.opaque.footer');
    expect(handle.getToken()?.token).toBe('v4.local.opaque.footer');
    expect(mockFetch).toHaveBeenCalledTimes(2);
    handle.destroy();
  });
});
