/**
 * Unhashed stable loader (`keroguard.min.js`, short Cache-Control max-age=300).
 * Loads the content-hashed immutable SDK bundle (`sdk.<8hex>.js`).
 */

export interface LoaderConfig {
  readonly hubUrl: string;
  readonly sdkUrl: string;
  readonly siteId: string;
}

declare global {
  interface Window {
    __KG_LOADER__?: LoaderConfig;
  }
}

export function bootstrapLoader(scriptEl: HTMLScriptElement | null): LoaderConfig | null {
  if (!scriptEl) return null;
  const siteId = scriptEl.dataset['siteId'] ?? '';
  const sdkUrl = scriptEl.dataset['sdkUrl'] ?? '';
  const hubUrl = scriptEl.dataset['hubUrl'] ?? '';
  if (!siteId || !sdkUrl) return null;

  const cfg: LoaderConfig = { hubUrl, sdkUrl, siteId };
  window.__KG_LOADER__ = cfg;

  const tag = document.createElement('script');
  tag.type = 'module';
  tag.src = sdkUrl;
  tag.async = true;
  tag.crossOrigin = 'anonymous';
  document.head.appendChild(tag);
  return cfg;
}

if (typeof document !== 'undefined' && document.currentScript instanceof HTMLScriptElement) {
  bootstrapLoader(document.currentScript);
}
