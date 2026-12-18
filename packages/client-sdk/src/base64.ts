/**
 * Base64url encoding/decoding with ES2026 feature detection and compact ES2022 fallback.
 *
 * Per AGENTS.md and `.agents/rules/client-sdk-ts.md`:
 * - Compile target is ES2022 for broad real-world browser compatibility.
 * - Use ES2026 `Uint8Array.prototype.toBase64()` / `Uint8Array.fromBase64()` ONLY via feature detection.
 */

interface Uint8ArrayEs2026 {
  toBase64?: (options?: { alphabet?: 'base64' | 'base64url'; omitPadding?: boolean }) => string;
}

interface Uint8ArrayCtorEs2026 {
  fromBase64?: (
    str: string,
    options?: { alphabet?: 'base64' | 'base64url'; lastChunkHandling?: 'loose' | 'strict' },
  ) => Uint8Array;
}

export function hasNativeBase64(): boolean {
  const proto = Uint8Array.prototype as unknown as Uint8ArrayEs2026;
  const ctor = Uint8Array as unknown as Uint8ArrayCtorEs2026;
  return typeof proto.toBase64 === 'function' && typeof ctor.fromBase64 === 'function';
}

export function toBase64Url(bytes: Uint8Array): string {
  const nativeFn = (bytes as unknown as Uint8ArrayEs2026).toBase64;
  if (typeof nativeFn === 'function') {
    return nativeFn.call(bytes, { alphabet: 'base64url', omitPadding: true });
  }

  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(encoded: string): Uint8Array {
  const nativeFn = (Uint8Array as unknown as Uint8ArrayCtorEs2026).fromBase64;
  if (typeof nativeFn === 'function') {
    return nativeFn.call(Uint8Array, encoded, { alphabet: 'base64url' });
  }

  const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const binary = atob(normalized + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
