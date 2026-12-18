import { describe, expect, it } from 'vitest';
import { fromBase64Url, toBase64Url } from '../src/base64.ts';

describe('base64url ES2026 + ES2022 fallback', () => {
  const sample = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);

  it('roundtrips with active runtime implementation', () => {
    const encoded = toBase64Url(sample);
    expect(encoded).not.toContain('+');
    expect(encoded).not.toContain('/');
    expect(encoded).not.toContain('=');
    expect(Array.from(fromBase64Url(encoded))).toEqual(Array.from(sample));
  });

  it('roundtrips identically when ES2026 Uint8Array base64 methods are absent (ES2022 simulation)', () => {
    const proto = Uint8Array.prototype as unknown as Record<string, unknown>;
    const ctor = Uint8Array as unknown as Record<string, unknown>;
    const origTo = proto['toBase64'];
    const origFrom = ctor['fromBase64'];

    try {
      delete proto['toBase64'];
      delete ctor['fromBase64'];

      const encoded = toBase64Url(sample);
      expect(encoded).toBe('AAEC-vv8_f7_');
      expect(Array.from(fromBase64Url(encoded))).toEqual(Array.from(sample));
    } finally {
      if (origTo !== undefined) proto['toBase64'] = origTo;
      if (origFrom !== undefined) ctor['fromBase64'] = origFrom;
    }
  });
});
