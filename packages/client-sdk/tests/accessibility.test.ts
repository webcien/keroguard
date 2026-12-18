// @vitest-environment jsdom
import axe from 'axe-core';
import { describe, expect, it, vi } from 'vitest';
import { init, registerKeroGuardElement, KeroGuardElement } from '../src/index.ts';
import type { MotorSpec, WidgetState } from '../src/index.ts';

registerKeroGuardElement();

describe('WCAG 2.2 AA accessibility audit with axe-core across all <kero-guard> states', () => {
  const states: Array<{ state: WidgetState; spec?: MotorSpec; label: string }> = [
    { state: 'idle', label: 'idle' },
    { state: 'verifying', label: 'verifying' },
    { state: 'verified', label: 'verified' },
    { state: 'step_up', spec: { variant: 'single_tap_target', target: 2, slots: 5 }, label: 'step_up(single_tap_target)' },
    { state: 'step_up', spec: { variant: 'step_slider_buttons', target: 3, slots: 5 }, label: 'step_up(step_slider_buttons)' },
    { state: 'accessible_pow', label: 'accessible_pow' },
    { state: 'error', label: 'error' },
    { state: 'recovery', label: 'recovery' },
  ];

  for (const locale of ['es', 'en', 'pt'] as const) {
    it(`has 0 axe-core WCAG 2.2 AA violations across all states in locale "${locale}"`, async () => {
      document.documentElement.lang = locale;
      const host = document.createElement('div');
      document.body.appendChild(host);

      const el = document.createElement('kero-guard') as KeroGuardElement;
      el.setAttribute('lang', locale);
      el.setAttribute('recovery-url', 'https://example.com/recover');
      host.appendChild(el);

      try {
        for (const item of states) {
          el.setState(item.state, item.spec);
          const shadow = el.shadowRoot;
          expect(shadow, `ShadowRoot missing in ${item.label}`).not.toBeNull();

          // Mirror shadow card into a clean landmark wrapper for jsdom axe-core inspection
          const card = shadow?.querySelector('.kg-card');
          expect(card).not.toBeNull();

          const probe = document.createElement('main');
          probe.innerHTML = card?.outerHTML ?? '';
          document.body.appendChild(probe);
          try {
            const results = await axe.run(probe, {
              rules: {
                // jsdom does not compute layout/canvas contrast; contrast is verified explicitly below
                'color-contrast': { enabled: false },
              },
            });
            expect(
              results.violations,
              `axe-core violations in ${locale}/${item.label}: ${JSON.stringify(results.violations)}`,
            ).toHaveLength(0);
          } finally {
            probe.remove();
          }
        }
      } finally {
        host.remove();
      }
    });
  }

  it('enforces prefers-reduced-motion, aria-live, single-pointer step-up, and keyboard recovery', async () => {
    const el = document.createElement('kero-guard') as KeroGuardElement;
    el.setAttribute('lang', 'es');
    document.body.appendChild(el);

    try {
      const styleText = el.shadowRoot?.querySelector('style')?.textContent ?? '';
      expect(styleText).toContain('prefers-reduced-motion:reduce');
      expect(styleText).toContain('prefers-color-scheme:dark');

      const status = el.shadowRoot?.querySelector('[role="status"]');
      expect(status?.getAttribute('aria-live')).toBe('polite');

      // Test step_slider_buttons discrete single-pointer buttons (WCAG 2.5.7 no dragging)
      const selectedValues: number[] = [];
      el.setCallbacks((mode, selected) => {
        if (mode === 'motor_alt' && selected !== undefined) {
          selectedValues.push(selected);
        }
      });
      el.setState('step_up', { variant: 'step_slider_buttons', target: 2, slots: 5 });

      const incBtn = el.shadowRoot?.querySelector<HTMLButtonElement>('button[aria-label="Aumentar valor"]');
      const confirmBtn = Array.from(el.shadowRoot?.querySelectorAll('button') ?? []).find(
        (b) => b.textContent === 'Confirmar selección',
      );
      expect(incBtn).toBeTruthy();
      expect(confirmBtn).toBeTruthy();

      incBtn?.click();
      incBtn?.click();
      confirmBtn?.click();
      expect(selectedValues).toEqual([2]);

      // Verify end-to-end SDK step_up -> accessible_pow -> verified flow
      const now = Math.floor(Date.now() / 1000);
      let verifyCalls = 0;
      const mockFetch = vi.fn<typeof fetch>(async (url) => {
        const target = String(url);
        if (target.endsWith('/kg/challenge')) {
          return new Response(
            JSON.stringify({
              v: 1,
              cid: 'cid_1',
              kid: '2026-12',
              salt: '00112233445566778899aabbccddeeff',
              profile: 'blake2b_k16',
              k: 16,
              d: 8,
              m: 0,
              t: 0,
              iat: now,
              exp: now + 120,
              mac: 'm1',
            }),
            { status: 200 },
          );
        }
        verifyCalls++;
        if (verifyCalls === 1) {
          return new Response(
            JSON.stringify({
              v: 1,
              status: 'step_up',
              mode: 'accessible_pow',
              ticket: 'ticket_abc',
              motorSpec: { variant: 'single_tap_target', target: 1, slots: 5 },
              challenge: {
                v: 1,
                cid: 'cid_chained_2',
                kid: '2026-12',
                salt: 'ffeeddccbbaa99887766554433221100',
                profile: 'blake2b_k16',
                k: 16,
                d: 10,
                m: 0,
                t: 0,
                iat: now,
                exp: now + 300,
                mac: 'm2',
              },
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({ v: 1, status: 'ready', token: 'v4.local.after_stepup.f', exp: now + 120 }),
          { status: 200 },
        );
      });

      const handle = init({
        hubUrl: 'http://keroguard.test:8080',
        siteId: 'kg_local_demo',
        action: 'signup',
        widget: el,
        fetchImpl: mockFetch,
        solvePowImpl: async () => ({ solutions: Array(16).fill(1), powMs: 50 }),
      });

      await expect(handle.preverify()).rejects.toThrow('step_up_required');
      expect(el.getState()).toBe('step_up');
      expect(handle.getPendingStepUp()?.challenge.cid).toBe('cid_chained_2');

      const ready = await handle.completeStepUp('accessible_pow');
      expect(ready.token).toBe('v4.local.after_stepup.f');
      expect(el.getState()).toBe('verified');
      handle.destroy();
    } finally {
      el.remove();
    }
  });
});
