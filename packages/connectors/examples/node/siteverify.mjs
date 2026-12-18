/**
 * Zero-dependency Node.js (v20+/v24+) reference client for KeroGuard `/kg/siteverify`.
 * Enforces 1500 ms timeout, canonical `form_hash` (PROTOCOL_V1 §4.4), and per-action failOpen/failClosed.
 */
import { createHash } from 'node:crypto';

function base64Url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function computeFormSchemaHash(action, fieldNames) {
  const unique = [...new Set(fieldNames.filter((n) => n && !n.startsWith('kg_')))].sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  return base64Url(createHash('sha256').update(`kg:schema:v1|${action}|${unique.join('\n')}`).digest());
}

export function computeFormHash(action, fields) {
  const keys = Object.keys(fields)
    .filter((k) => k && !k.startsWith('kg_'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  let canonical = `kg:form:v1|${action}|`;
  for (const k of keys) {
    canonical += `${k}=${String(fields[k] ?? '').replace(/\r\n/g, '\n')}\0`;
  }
  return base64Url(createHash('sha256').update(canonical).digest());
}

export async function siteVerify({
  hubUrl,
  siteSecret,
  token,
  expectedAction,
  expectedOrigin,
  fields = null,
  failOpen = false,
  timeoutMs = 1500,
}) {
  if (!token) {
    return { valid: false, verdict: 'deny', error: 'missing_token' };
  }

  const formHash = fields ? computeFormHash(expectedAction, fields) : null;
  const formSchemaHash = fields ? computeFormSchemaHash(expectedAction, Object.keys(fields)) : null;

  try {
    const res = await fetch(`${hubUrl.replace(/\/+$/, '')}/kg/siteverify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${siteSecret}`,
      },
      body: JSON.stringify({
        v: 1,
        token,
        expectedAction,
        expectedOrigin,
        formHash,
        formSchemaHash,
      }),
      signal: AbortSignal.timeout(Math.min(1500, timeoutMs)),
    });
    if (!res.ok) throw new Error(`http_${res.status}`);
    return await res.json();
  } catch {
    return {
      valid: false,
      verdict: failOpen ? 'allow' : 'deny',
      failOpenTriggered: failOpen,
      error: 'hub_unavailable',
    };
  }
}
