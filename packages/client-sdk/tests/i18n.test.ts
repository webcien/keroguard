import { describe, expect, it } from 'vitest';
import { en, es, getMessages, pt, resolveLocale } from '../src/i18n/index.ts';

describe('i18n es/en/pt parity', () => {
  it('maintains exact key parity across es, en, and pt', () => {
    const esKeys = Object.keys(es).sort();
    const enKeys = Object.keys(en).sort();
    const ptKeys = Object.keys(pt).sort();

    expect(enKeys).toEqual(esKeys);
    expect(ptKeys).toEqual(esKeys);

    for (const key of esKeys) {
      expect((es as unknown as Record<string, string>)[key]?.length).toBeGreaterThan(0);
      expect((en as unknown as Record<string, string>)[key]?.length).toBeGreaterThan(0);
      expect((pt as unknown as Record<string, string>)[key]?.length).toBeGreaterThan(0);
    }
  });

  it('resolves language prefixes cleanly with es fallback', () => {
    expect(resolveLocale('en-US')).toBe('en');
    expect(resolveLocale('pt-BR')).toBe('pt');
    expect(resolveLocale('es-MX')).toBe('es');
    expect(resolveLocale('fr-FR')).toBe('es');
    expect(getMessages('en').verified).toBe(en.verified);
  });
});
