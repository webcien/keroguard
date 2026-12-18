import { es } from './es.ts';
import { en } from './en.ts';
import { pt } from './pt.ts';
import type { LocaleCode, KeroGuardMessages } from './types.ts';

const CATALOG: Record<LocaleCode, KeroGuardMessages> = { es, en, pt };

export function resolveLocale(lang?: string): LocaleCode {
  const raw = (lang ?? (typeof document !== 'undefined' ? document.documentElement.lang : '') ?? 'es')
    .trim()
    .toLowerCase();
  if (raw.startsWith('en')) return 'en';
  if (raw.startsWith('pt')) return 'pt';
  return 'es';
}

export function getMessages(lang?: string): KeroGuardMessages {
  return CATALOG[resolveLocale(lang)];
}

export { es, en, pt };
export type { LocaleCode, KeroGuardMessages };
