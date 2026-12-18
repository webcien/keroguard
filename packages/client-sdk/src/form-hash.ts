import { toBase64Url } from './base64.ts';

const encoder = new TextEncoder();

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  return toBase64Url(new Uint8Array(digest));
}

/**
 * Canonical `form_schema_hash` per PROTOCOL_V1 §4.4.
 * Matches PHP 8.6 `KeroGuard\Crypto\FormHash::computeSchemaHash()` bit-for-bit.
 */
export async function computeFormSchemaHash(action: string, fieldNames: readonly string[]): Promise<string> {
  const unique = new Set<string>();
  for (const name of fieldNames) {
    if (!name || name.startsWith('kg_')) continue;
    unique.add(name);
  }
  const sorted = Array.from(unique).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return sha256Base64Url(`kg:schema:v1|${action}|${sorted.join('\n')}`);
}

/**
 * Canonical `form_hash` per PROTOCOL_V1 §4.4 (mitigates token relay).
 * Matches PHP 8.6 `KeroGuard\Crypto\FormHash::computeFormHash()` bit-for-bit.
 */
export async function computeFormHash(action: string, fields: Record<string, string>): Promise<string> {
  const keys = Object.keys(fields)
    .filter((name) => name !== '' && !name.startsWith('kg_'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  let canonical = `kg:form:v1|${action}|`;
  for (const key of keys) {
    const val = (fields[key] ?? '').replace(/\r\n/g, '\n');
    canonical += `${key}=${val}\0`;
  }
  return sha256Base64Url(canonical);
}

/**
 * Extracts non-KeroGuard string fields from an HTMLFormElement.
 */
export function collectFormFields(form: HTMLFormElement): { names: string[]; values: Record<string, string> } {
  const fd = new FormData(form);
  const names: string[] = [];
  const values: Record<string, string> = {};
  for (const [key, val] of fd.entries()) {
    if (!key || key.startsWith('kg_') || typeof val !== 'string') continue;
    names.push(key);
    values[key] = val;
  }
  return { names, values };
}
