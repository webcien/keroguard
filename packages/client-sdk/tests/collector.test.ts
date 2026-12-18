import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { encodeTraceViaWasm } from '../src/blob-worker.ts';
import type { QuantizedEvent } from '../src/collector.ts';

interface CodecVectorEvent {
  type: number;
  is_trusted: boolean;
  pointer_type: number;
  coalesced: boolean;
  dt_ms: number;
  dx_q: number;
  dy_q: number;
  rel_x_q8: number;
  rel_y_q8: number;
}

interface CodecVector {
  id: string;
  flags: number;
  duration_ms: number;
  event_count: number;
  events: CodecVectorEvent[];
  events_omitted_for_brevity: boolean;
  expected_b64url: string;
  expected_byte_len: number;
}

describe('collector -> WASM kg_encode_events parity with event_codec_v1.json', () => {
  const manifestPath = resolve(process.cwd(), '../core-wasm/dist/manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { wasm: string };
  const wasmBytes = new Uint8Array(readFileSync(resolve(process.cwd(), '../core-wasm/dist', manifest.wasm)));

  const vectorsPath = resolve(process.cwd(), '../../tests/vectors/event_codec_v1.json');
  const doc = JSON.parse(readFileSync(vectorsPath, 'utf8')) as { valid_vectors: CodecVector[] };

  it('produces exact expected_b64url for every shared event_codec_v1 vector', async () => {
    for (const v of doc.valid_vectors) {
      if (v.events_omitted_for_brevity) continue;
      const mapped: QuantizedEvent[] = v.events.map((e) => ({
        type: e.type,
        isTrusted: e.is_trusted,
        pointerType: e.pointer_type,
        coalesced: e.coalesced,
        dtMs: e.dt_ms,
        dxQ: e.dx_q,
        dyQ: e.dy_q,
        relXQ8: e.rel_x_q8,
        relYQ8: e.rel_y_q8,
      }));
      const encoded = await encodeTraceViaWasm(wasmBytes, {
        flags: v.flags,
        durationMs: v.duration_ms,
        events: mapped,
      });
      expect(encoded, `mismatch for ${v.id}`).toBe(v.expected_b64url);
    }
  });
});
