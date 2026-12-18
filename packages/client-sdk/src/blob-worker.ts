import { toBase64Url } from './base64.ts';
import { packEventsForWasm } from './collector.ts';
import type { TraceSnapshot } from './collector.ts';

/**
 * Cross-origin Blob URL Web Worker bridge for `core.<hash>.wasm`, with automatic
 * main-thread time-slicing fallback when strict CSP blocks `blob:` workers.
 *
 * Strictly single-threaded (no SharedArrayBuffer, no COOP/COEP required).
 */

export interface PowChallenge {
  readonly v: 1;
  readonly cid: string;
  readonly kid: string;
  readonly salt: string;
  readonly profile: 'blake2b_k16' | 'argon2id_lite';
  readonly k: number;
  readonly d: number;
  readonly m: number;
  readonly t: number;
  readonly iat: number;
  readonly exp: number;
  readonly mac: string;
}

export interface PowSolution {
  readonly solutions: number[];
  readonly powMs: number;
  readonly encodedEvents?: string;
}

interface WasmExports {
  readonly memory: WebAssembly.Memory;
  readonly kg_alloc: (len: number) => number;
  readonly kg_free: (ptr: number, len: number) => void;
  readonly kg_solve_blake2b_sub: (
    saltPtr: number,
    cidPtr: number,
    cidLen: number,
    subIndex: number,
    difficulty: number,
    startNonce: bigint,
    maxIters: bigint,
  ) => bigint;
  readonly kg_solve_argon2id: (
    saltPtr: number,
    cidPtr: number,
    cidLen: number,
    memoryKib: number,
    iterations: number,
    difficulty: number,
    startNonce: bigint,
    maxIters: bigint,
  ) => bigint;
  readonly kg_encode_events: (
    flags: number,
    durationMs: number,
    recordsPtr: number,
    eventCount: number,
    outPtr: number,
    outCap: number,
  ) => number;
}

const WORKER_SCRIPT = `
let wasmPromise = null;
function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
async function loadWasm(url) {
  if (!wasmPromise) {
    wasmPromise = (async () => {
      const res = await fetch(url, { mode: 'cors' });
      if (!res.ok) throw new Error('wasm_fetch_' + res.status);
      try {
        const inst = await WebAssembly.instantiateStreaming(res.clone());
        return inst.instance.exports;
      } catch {
        const buf = await res.arrayBuffer();
        const inst = await WebAssembly.instantiate(buf);
        return inst.instance.exports;
      }
    })();
  }
  return wasmPromise;
}
self.onmessage = async (ev) => {
  const { wasmUrl, challenge, trace } = ev.data;
  try {
    const exp = await loadWasm(wasmUrl);
    const t0 = performance.now();
    const salt = hexToBytes(challenge.salt);
    const cid = new TextEncoder().encode(challenge.cid);
    const sp = exp.kg_alloc(16);
    const cp = exp.kg_alloc(cid.length);
    new Uint8Array(exp.memory.buffer, sp, 16).set(salt);
    new Uint8Array(exp.memory.buffer, cp, cid.length).set(cid);
    const solutions = [];
    if (challenge.profile === 'argon2id_lite') {
      const n = exp.kg_solve_argon2id(sp, cp, cid.length, challenge.m, challenge.t, challenge.d, 0n, 4096n);
      if (n === 18446744073709551615n) throw new Error('pow_not_found');
      solutions.push(Number(n));
    } else {
      for (let i = 0; i < challenge.k; i++) {
        const n = exp.kg_solve_blake2b_sub(sp, cp, cid.length, i, challenge.d, 0n, 2000000n);
        if (n === 18446744073709551615n) throw new Error('pow_not_found');
        solutions.push(Number(n));
      }
    }
    exp.kg_free(sp, 16);
    exp.kg_free(cp, cid.length);
    let encodedBytes = null;
    if (trace) {
      const rec = trace.packed;
      const count = trace.count;
      const rp = rec.byteLength > 0 ? exp.kg_alloc(rec.byteLength) : 0;
      const cap = Math.max(64, 16 + count * 18);
      const op = exp.kg_alloc(cap);
      if (rp) new Uint8Array(exp.memory.buffer, rp, rec.byteLength).set(rec);
      const written = exp.kg_encode_events(trace.flags, trace.durationMs, rp, count, op, cap);
      if (written > 0) encodedBytes = new Uint8Array(exp.memory.buffer.slice(op, op + written));
      if (rp) exp.kg_free(rp, rec.byteLength);
      exp.kg_free(op, cap);
    }
    self.postMessage({ ok: true, solutions, powMs: Math.round(performance.now() - t0), encodedBytes });
  } catch (err) {
    self.postMessage({ ok: false, error: err instanceof Error ? err.message : 'worker_error' });
  }
};
`;

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function yieldFrame(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

async function instantiateWasm(wasmSource: string | Uint8Array): Promise<WasmExports> {
  if (wasmSource instanceof Uint8Array) {
    const copy = new Uint8Array(wasmSource.byteLength);
    copy.set(wasmSource);
    const { instance } = await WebAssembly.instantiate(copy.buffer);
    return instance.exports as unknown as WasmExports;
  }
  const res = await fetch(wasmSource, { mode: 'cors' });
  if (!res.ok) {
    throw new Error(`wasm_fetch_${res.status}`);
  }
  try {
    const inst = await WebAssembly.instantiateStreaming(res.clone());
    return inst.instance.exports as unknown as WasmExports;
  } catch {
    const buf = await res.arrayBuffer();
    const inst = await WebAssembly.instantiate(buf);
    return inst.instance.exports as unknown as WasmExports;
  }
}

function encodeSnapshotWithExports(exp: WasmExports, snapshot: TraceSnapshot): string {
  const packed = packEventsForWasm(snapshot.events);
  const count = packed.byteLength / 16;
  const rp = packed.byteLength > 0 ? exp.kg_alloc(packed.byteLength) : 0;
  const cap = Math.max(64, 16 + count * 18);
  const op = exp.kg_alloc(cap);

  try {
    if (rp) {
      new Uint8Array(exp.memory.buffer, rp, packed.byteLength).set(packed);
    }
    const written = exp.kg_encode_events(snapshot.flags, snapshot.durationMs, rp, count, op, cap);
    if (written === 0) {
      return '';
    }
    return toBase64Url(new Uint8Array(exp.memory.buffer.slice(op, op + written)));
  } finally {
    if (rp) exp.kg_free(rp, packed.byteLength);
    exp.kg_free(op, cap);
  }
}

/**
 * Encodes a quantized trace snapshot using `core.<hash>.wasm` `kg_encode_events`.
 */
export async function encodeTraceViaWasm(
  wasmSource: string | Uint8Array,
  snapshot: TraceSnapshot,
): Promise<string> {
  const exp = await instantiateWasm(wasmSource);
  return encodeSnapshotWithExports(exp, snapshot);
}

/**
 * Main-thread time-slicing fallback solver (used if strict CSP blocks `blob:` Workers or in tests).
 */
export async function solvePowTimeSliced(
  wasmSource: string | Uint8Array,
  challenge: PowChallenge,
  trace?: TraceSnapshot,
): Promise<PowSolution> {
  const exp = await instantiateWasm(wasmSource);
  const t0 = performance.now();
  const salt = hexToBytes(challenge.salt);
  const cid = new TextEncoder().encode(challenge.cid);
  const sp = exp.kg_alloc(16);
  const cp = exp.kg_alloc(cid.length);

  try {
    new Uint8Array(exp.memory.buffer, sp, 16).set(salt);
    new Uint8Array(exp.memory.buffer, cp, cid.length).set(cid);

    const solutions: number[] = [];
    if (challenge.profile === 'argon2id_lite') {
      let start = 0n;
      const chunk = 8n;
      let found: bigint | null = null;
      while (start < 4096n) {
        const res = exp.kg_solve_argon2id(sp, cp, cid.length, challenge.m, challenge.t, challenge.d, start, chunk);
        if (res !== 18446744073709551615n) {
          found = res;
          break;
        }
        start += chunk;
        await yieldFrame();
      }
      if (found === null) throw new Error('pow_not_found');
      solutions.push(Number(found));
    } else {
      for (let i = 0; i < challenge.k; i++) {
        const res = exp.kg_solve_blake2b_sub(sp, cp, cid.length, i, challenge.d, 0n, 2_000_000n);
        if (res === 18446744073709551615n) throw new Error('pow_not_found');
        solutions.push(Number(res));
        if ((i & 3) === 3) {
          await yieldFrame();
        }
      }
    }

    const powMs = Math.round(performance.now() - t0);
    if (trace) {
      return { solutions, powMs, encodedEvents: encodeSnapshotWithExports(exp, trace) };
    }
    return { solutions, powMs };
  } finally {
    exp.kg_free(sp, 16);
    exp.kg_free(cp, cid.length);
  }
}

/**
 * Solves PoW (and optionally encodes the quantized trace) inside a dedicated Blob URL Web Worker,
 * automatically degrading to time-slicing if `Worker` or `blob:` URLs are blocked by CSP.
 */
export async function solvePow(
  wasmUrl: string,
  challenge: PowChallenge,
  trace?: TraceSnapshot,
): Promise<PowSolution> {
  if (typeof Worker === 'undefined' || typeof Blob === 'undefined' || typeof URL.createObjectURL !== 'function') {
    return solvePowTimeSliced(wasmUrl, challenge, trace);
  }

  let blobUrl = '';
  try {
    blobUrl = URL.createObjectURL(new Blob([WORKER_SCRIPT], { type: 'text/javascript' }));
    const worker = new Worker(blobUrl);

    return await new Promise<PowSolution>((resolve, reject) => {
      worker.onmessage = (
        ev: MessageEvent<{ ok: boolean; solutions?: number[]; powMs?: number; encodedBytes?: Uint8Array | null; error?: string }>,
      ) => {
        worker.terminate();
        URL.revokeObjectURL(blobUrl);
        if (ev.data.ok && ev.data.solutions) {
          const encodedEvents = ev.data.encodedBytes ? toBase64Url(ev.data.encodedBytes) : undefined;
          resolve(
            encodedEvents !== undefined
              ? { solutions: ev.data.solutions, powMs: ev.data.powMs ?? 0, encodedEvents }
              : { solutions: ev.data.solutions, powMs: ev.data.powMs ?? 0 },
          );
        } else {
          reject(new Error(ev.data.error ?? 'worker_failed'));
        }
      };
      worker.onerror = () => {
        worker.terminate();
        URL.revokeObjectURL(blobUrl);
        solvePowTimeSliced(wasmUrl, challenge, trace).then(resolve, reject);
      };

      const packedTrace = trace
        ? {
            flags: trace.flags,
            durationMs: trace.durationMs,
            packed: packEventsForWasm(trace.events),
            count: Math.min(trace.events.length, 400),
          }
        : null;
      worker.postMessage({ wasmUrl, challenge, trace: packedTrace });
    });
  } catch {
    if (blobUrl) URL.revokeObjectURL(blobUrl);
    return solvePowTimeSliced(wasmUrl, challenge, trace);
  }
}
