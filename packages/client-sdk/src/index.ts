import { fromBase64Url, hasNativeBase64, toBase64Url } from './base64.ts';
import { encodeTraceViaWasm, solvePow, solvePowTimeSliced } from './blob-worker.ts';
import type { PowChallenge, PowSolution } from './blob-worker.ts';
import { createCollector, packEventsForWasm } from './collector.ts';
import type { EventCollector, QuantizedEvent, TraceSnapshot } from './collector.ts';
import { registerKeroGuardElement, KeroGuardElement } from './component.ts';
import type { WidgetState } from './component.ts';
import { collectFormFields, computeFormHash, computeFormSchemaHash } from './form-hash.ts';
import { getMessages, resolveLocale } from './i18n/index.ts';
import type { LocaleCode, KeroGuardMessages } from './i18n/types.ts';
import type { MotorSpec } from './step-up-ui.ts';

export const PROTOCOL_VERSION = 1 as const;

export interface KeroGuardInitOptions {
  readonly hubUrl: string;
  readonly wasmUrl?: string;
  readonly siteId: string;
  readonly action: string;
  readonly locale?: LocaleCode;
  readonly widget?: KeroGuardElement | null;
  readonly fetchImpl?: typeof fetch;
  readonly solvePowImpl?: (wasmUrl: string, challenge: PowChallenge, trace?: TraceSnapshot) => Promise<PowSolution>;
}

export interface ReadyToken {
  readonly token: string;
  readonly exp: number;
  readonly formSchemaHash: string | null;
}

export interface StepUpChallengeData {
  readonly ticket: string;
  readonly motorSpec: MotorSpec;
  readonly challenge: PowChallenge;
  readonly formSchemaHash: string | null;
}

export interface KeroGuardHandle {
  readonly protocolVersion: 1;
  readonly siteId: string;
  readonly action: string;
  readonly messages: KeroGuardMessages;
  preverify: (
    formSchemaHash?: string | null,
    honeypotFilled?: boolean,
    trace?: TraceSnapshot,
    fieldCount?: number,
  ) => Promise<ReadyToken>;
  completeStepUp: (
    mode: 'accessible_pow' | 'motor_alt',
    selected?: number,
    trace?: TraceSnapshot,
  ) => Promise<ReadyToken>;
  getPendingStepUp: () => StepUpChallengeData | null;
  getToken: () => ReadyToken | null;
  attachToForm: (form: HTMLFormElement) => () => void;
  destroy: () => void;
}

registerKeroGuardElement();

/**
 * KeroGuard browser SDK (ES2022 + ES2026 feature detection, 0 runtime dependencies).
 * Handles pre-verification, background renewal, WCAG 2.2 AA step-up, and `form_hash`.
 */
export function init(options: KeroGuardInitOptions): KeroGuardHandle {
  const hubBase = options.hubUrl.replace(/\/+$/, '');
  const wasmUrl = options.wasmUrl ?? `${hubBase}/assets/core.wasm`;
  const fetchFn = options.fetchImpl ?? fetch;
  const solver = options.solvePowImpl ?? solvePow;
  const messages = getMessages(options.locale);
  const widget = options.widget ?? null;

  let currentToken: ReadyToken | null = null;
  let pendingStepUp: StepUpChallengeData | null = null;
  let renewTimer: ReturnType<typeof setTimeout> | null = null;
  let inflight: Promise<ReadyToken> | null = null;
  let destroyed = false;

  const clearRenew = (): void => {
    if (renewTimer !== null) {
      clearTimeout(renewTimer);
      renewTimer = null;
    }
  };

  const scheduleRenewal = (exp: number, schemaHash: string | null): void => {
    clearRenew();
    if (destroyed) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const delayMs = Math.max(5_000, (exp - nowSec - 15) * 1000);
    renewTimer = setTimeout(() => {
      if (!destroyed) {
        void preverify(schemaHash, false).catch(() => {
          currentToken = null;
        });
      }
    }, delayMs);
  };

  const finalizeReady = (token: string, exp: number, formSchemaHash: string | null): ReadyToken => {
    const ready: ReadyToken = { token, exp, formSchemaHash };
    currentToken = ready;
    pendingStepUp = null;
    widget?.setState('verified');
    scheduleRenewal(ready.exp, formSchemaHash);
    return ready;
  };

  const completeStepUp = async (
    mode: 'accessible_pow' | 'motor_alt',
    selected?: number,
    trace?: TraceSnapshot,
  ): Promise<ReadyToken> => {
    const pending = pendingStepUp;
    if (!pending) {
      return preverify(null, false, trace);
    }
    widget?.setState(mode === 'accessible_pow' ? 'accessible_pow' : 'verifying');
    const solved = await solver(wasmUrl, pending.challenge, trace);
    const vRes = await fetchFn(`${hubBase}/kg/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({
        ...pending.challenge,
        siteId: options.siteId,
        action: options.action,
        solutions: solved.solutions,
        powMs: solved.powMs,
        events: solved.encodedEvents ?? '',
        formSchemaHash: pending.formSchemaHash,
        stepUp: { mode, ticket: pending.ticket, ...(selected !== undefined ? { selected } : {}) },
      }),
    });
    if (!vRes.ok) {
      widget?.setState('error');
      throw new Error(`stepup_http_${vRes.status}`);
    }
    const body = (await vRes.json()) as { status?: string; token?: string; exp?: number };
    if (body.status !== 'ready' || !body.token || typeof body.exp !== 'number') {
      widget?.setState('error');
      throw new Error('stepup_not_ready');
    }
    return finalizeReady(body.token, body.exp, pending.formSchemaHash);
  };

  const preverify = async (
    formSchemaHash: string | null = null,
    honeypotFilled = false,
    trace?: TraceSnapshot,
    fieldCount = 0,
  ): Promise<ReadyToken> => {
    if (inflight) return inflight;

    inflight = (async () => {
      widget?.setState('verifying');
      const chRes = await fetchFn(`${hubBase}/kg/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: JSON.stringify({ v: PROTOCOL_VERSION, siteId: options.siteId, action: options.action }),
      });
      if (!chRes.ok) {
        widget?.setState('error');
        throw new Error(`challenge_http_${chRes.status}`);
      }
      const challenge = (await chRes.json()) as PowChallenge;
      const solved = await solver(wasmUrl, challenge, trace);

      const vRes = await fetchFn(`${hubBase}/kg/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: JSON.stringify({
          ...challenge,
          siteId: options.siteId,
          action: options.action,
          solutions: solved.solutions,
          powMs: solved.powMs,
          events: solved.encodedEvents ?? '',
          fieldCount,
          formSchemaHash,
          honeypotFilled,
        }),
      });
      if (!vRes.ok) {
        widget?.setState('error');
        throw new Error(`verify_http_${vRes.status}`);
      }

      const verified = (await vRes.json()) as {
        status?: string;
        token?: string;
        exp?: number;
        ticket?: string;
        motorSpec?: MotorSpec;
        challenge?: PowChallenge;
      };

      if (verified.status === 'step_up' && verified.ticket && verified.challenge && verified.motorSpec) {
        pendingStepUp = {
          ticket: verified.ticket,
          motorSpec: verified.motorSpec,
          challenge: verified.challenge,
          formSchemaHash,
        };
        widget?.setState('step_up', verified.motorSpec);
        throw new Error('step_up_required');
      }

      if (verified.status !== 'ready' || !verified.token || typeof verified.exp !== 'number') {
        widget?.setState('error');
        throw new Error('verify_not_ready');
      }

      return finalizeReady(verified.token, verified.exp, formSchemaHash);
    })();

    try {
      return await inflight;
    } finally {
      inflight = null;
    }
  };

  if (widget) {
    widget.setCallbacks(
      (mode, selected) => {
        void completeStepUp(mode, selected).catch(() => {
          widget.setState('error');
        });
      },
      () => {
        void preverify(null, false).catch(() => {
          widget.setState('error');
        });
      },
    );
  }

  const ensureHidden = (form: HTMLFormElement, name: string): HTMLInputElement => {
    const existing = form.querySelector<HTMLInputElement>(`input[name="${name}"]`);
    if (existing) return existing;
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    form.appendChild(input);
    return input;
  };

  const attachToForm = (form: HTMLFormElement): (() => void) => {
    const tokenInput = ensureHidden(form, 'kg_token');
    const formHashInput = ensureHidden(form, 'kg_form_hash');
    const schemaHashInput = ensureHidden(form, 'kg_form_schema_hash');
    const collector = createCollector(form);

    let hpInput = form.querySelector<HTMLInputElement>('input[name="kg_hp_ref"]');
    if (!hpInput) {
      hpInput = document.createElement('input');
      hpInput.type = 'text';
      hpInput.name = 'kg_hp_ref';
      hpInput.tabIndex = -1;
      hpInput.autocomplete = 'off';
      hpInput.setAttribute('aria-hidden', 'true');
      hpInput.setAttribute('inert', '');
      hpInput.style.cssText = 'position:absolute;left:-9999px;width:1px;height:1px;opacity:0;pointer-events:none;';
      form.appendChild(hpInput);
    }

    const triggerPreverify = (): void => {
      if (currentToken && currentToken.exp > Math.floor(Date.now() / 1000) + 10) return;
      const { names } = collectFormFields(form);
      void computeFormSchemaHash(options.action, names)
        .then((schemaHash) => {
          schemaHashInput.value = schemaHash;
          return preverify(schemaHash, Boolean(hpInput?.value), collector.snapshot(), names.length).then((ready) => {
            tokenInput.value = ready.token;
          });
        })
        .catch(() => {
          // Handled cleanly via step-up UI or submit
        });
    };

    const onFocusIn = (): void => {
      triggerPreverify();
    };

    let submitting = false;
    const onSubmit = (ev: SubmitEvent): void => {
      if (submitting) return;
      ev.preventDefault();
      submitting = true;

      void (async () => {
        try {
          const { names, values } = collectFormFields(form);
          const [schemaHash, formHash] = await Promise.all([
            computeFormSchemaHash(options.action, names),
            computeFormHash(options.action, values),
          ]);
          const nowSec = Math.floor(Date.now() / 1000);
          let ready = currentToken;
          if (!ready || ready.exp <= nowSec + 5 || ready.formSchemaHash !== schemaHash) {
            ready = await preverify(schemaHash, Boolean(hpInput?.value), collector.snapshot(), names.length);
          }
          tokenInput.value = ready.token;
          formHashInput.value = formHash;
          schemaHashInput.value = schemaHash;
          form.submit();
        } finally {
          submitting = false;
        }
      })();
    };

    form.addEventListener('focusin', onFocusIn, { once: true });
    form.addEventListener('submit', onSubmit);

    return () => {
      collector.stop();
      form.removeEventListener('focusin', onFocusIn);
      form.removeEventListener('submit', onSubmit);
    };
  };

  return {
    protocolVersion: PROTOCOL_VERSION,
    siteId: options.siteId,
    action: options.action,
    messages,
    preverify,
    completeStepUp,
    getPendingStepUp: () => pendingStepUp,
    getToken: () => currentToken,
    attachToForm,
    destroy: () => {
      destroyed = true;
      clearRenew();
    },
  };
}

export {
  collectFormFields,
  computeFormHash,
  computeFormSchemaHash,
  createCollector,
  encodeTraceViaWasm,
  fromBase64Url,
  getMessages,
  hasNativeBase64,
  packEventsForWasm,
  registerKeroGuardElement,
  resolveLocale,
  solvePow,
  solvePowTimeSliced,
  toBase64Url,
  KeroGuardElement,
};
export type {
  EventCollector,
  LocaleCode,
  MotorSpec,
  PowChallenge,
  PowSolution,
  QuantizedEvent,
  TraceSnapshot,
  KeroGuardMessages,
  WidgetState,
};
