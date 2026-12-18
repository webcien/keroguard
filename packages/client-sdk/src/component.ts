import { getMessages } from './i18n/index.ts';
import type { KeroGuardMessages } from './i18n/types.ts';
import { renderStepUpControls } from './step-up-ui.ts';
import type { MotorSpec } from './step-up-ui.ts';

export type WidgetState = 'idle' | 'verifying' | 'verified' | 'step_up' | 'accessible_pow' | 'error' | 'recovery';

const STYLES = `
:host{display:block;font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.4;--bg:#fff;--fg:#111827;--bd:#6b7280;--pri:#1d4ed8;--pri-fg:#fff;--sec:#f3f4f6;--focus:#1d4ed8;--ok:#166534;--err:#991b1b}
@media(prefers-color-scheme:dark){:host(:not([theme="light"])){--bg:#111827;--fg:#f9fafb;--bd:#9ca3af;--pri:#93c5fd;--pri-fg:#0f172a;--sec:#1f2937;--focus:#93c5fd;--ok:#86efac;--err:#fca5a5}}
:host([theme="dark"]){--bg:#111827;--fg:#f9fafb;--bd:#9ca3af;--pri:#93c5fd;--pri-fg:#0f172a;--sec:#1f2937;--focus:#93c5fd;--ok:#86efac;--err:#fca5a5}
.kg-card{background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:12px;max-width:420px}
.kg-status{display:flex;align-items:center;gap:8px;font-weight:600;margin:0}
.kg-dot{width:10px;height:10px;border-radius:50%;background:var(--bd);flex-shrink:0}
.kg-card[data-state="verified"] .kg-dot{background:var(--ok)}
.kg-card[data-state="error"] .kg-dot{background:var(--err)}
.kg-card[data-state="verifying"] .kg-dot,.kg-card[data-state="accessible_pow"] .kg-dot{background:var(--pri)}
.kg-body{margin-top:10px}
.kg-sub,.kg-prompt,.kg-hint{margin:6px 0;font-size:13px}
.kg-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}
.kg-btn{min-height:44px;padding:8px 12px;border-radius:6px;border:1px solid var(--bd);background:var(--sec);color:var(--fg);font:inherit;font-weight:600;cursor:pointer}
.kg-btn-primary{background:var(--pri);color:var(--pri-fg);border-color:var(--pri);width:100%}
.kg-slot{min-width:44px;text-align:center}
.kg-slot-target{border:2px solid var(--pri)}
.kg-link{display:inline-block;margin-top:10px;background:none;border:0;padding:4px 0;color:var(--fg);text-decoration:underline;font:inherit;font-size:13px;cursor:pointer}
.kg-btn:focus-visible,.kg-link:focus-visible,a:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.kg-btn:disabled{opacity:.55;cursor:not-allowed}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
`;

const BaseHTMLElement: typeof HTMLElement =
  typeof HTMLElement !== 'undefined' ? HTMLElement : (class {} as unknown as typeof HTMLElement);

/**
 * Accessible `<kero-guard>` Web Component encapsulated in Shadow DOM.
 * Supports light/dark themes, `prefers-reduced-motion`, WCAG 2.2 AA, and `es`/`en`/`pt` i18n.
 */
export class KeroGuardElement extends BaseHTMLElement {
  static observedAttributes = ['lang', 'theme', 'recovery-url'];

  private readonly shadow: ShadowRoot;
  private readonly card: HTMLElement;
  private readonly statusText: HTMLElement;
  private readonly bodyEl: HTMLElement;
  private readonly recoveryToggle: HTMLButtonElement;
  private state: WidgetState = 'idle';
  private motorSpec: MotorSpec = { variant: 'single_tap_target', target: 2, slots: 5 };
  private stepUpHandler: ((mode: 'accessible_pow' | 'motor_alt', selected?: number) => void) | null = null;
  private retryHandler: (() => void) | null = null;

  constructor() {
    super();
    this.shadow = this.attachShadow({ mode: 'open' });

    const style = document.createElement('style');
    style.textContent = STYLES;

    this.card = document.createElement('section');
    this.card.className = 'kg-card';
    this.card.setAttribute('role', 'region');

    const statusWrap = document.createElement('div');
    statusWrap.className = 'kg-status';
    statusWrap.setAttribute('role', 'status');
    statusWrap.setAttribute('aria-live', 'polite');

    const dot = document.createElement('span');
    dot.className = 'kg-dot';
    dot.setAttribute('aria-hidden', 'true');

    this.statusText = document.createElement('span');
    statusWrap.append(dot, this.statusText);

    this.bodyEl = document.createElement('div');
    this.bodyEl.className = 'kg-body';

    this.recoveryToggle = document.createElement('button');
    this.recoveryToggle.type = 'button';
    this.recoveryToggle.className = 'kg-link';
    this.recoveryToggle.addEventListener('click', () => {
      this.setState('recovery');
      this.dispatchEvent(new CustomEvent('kg-recovery', { bubbles: true, composed: true }));
    });

    this.card.append(statusWrap, this.bodyEl, this.recoveryToggle);
    this.shadow.append(style, this.card);
    this.render();
  }

  attributeChangedCallback(): void {
    this.render();
  }

  setCallbacks(
    onStepUp: (mode: 'accessible_pow' | 'motor_alt', selected?: number) => void,
    onRetry?: () => void,
  ): void {
    this.stepUpHandler = onStepUp;
    this.retryHandler = onRetry ?? null;
  }

  setState(next: WidgetState, motorSpec?: MotorSpec): void {
    this.state = next;
    if (motorSpec) {
      this.motorSpec = motorSpec;
    }
    this.render();
  }

  getState(): WidgetState {
    return this.state;
  }

  private messages(): KeroGuardMessages {
    return getMessages(this.getAttribute('lang') ?? undefined);
  }

  private render(): void {
    const msg = this.messages();
    this.card.setAttribute('aria-label', msg.regionLabel);
    this.card.setAttribute('data-state', this.state);
    this.recoveryToggle.textContent = msg.recoveryLink;
    this.recoveryToggle.hidden = this.state === 'recovery' || this.state === 'verified';
    this.bodyEl.textContent = '';

    switch (this.state) {
      case 'idle':
        this.statusText.textContent = msg.idle;
        break;
      case 'verifying':
        this.statusText.textContent = msg.verifying;
        break;
      case 'verified':
        this.statusText.textContent = msg.verified;
        break;
      case 'accessible_pow':
        this.statusText.textContent = msg.accessibleVerifying;
        break;
      case 'step_up':
        this.statusText.textContent = msg.stepUpTitle;
        renderStepUpControls(this.bodyEl, msg, this.motorSpec, {
          onAccessiblePow: () => {
            this.setState('accessible_pow');
            this.stepUpHandler?.('accessible_pow');
          },
          onMotorSelect: (selected) => {
            this.setState('verifying');
            this.stepUpHandler?.('motor_alt', selected);
          },
        });
        break;
      case 'error': {
        this.statusText.textContent = msg.errorGeneric;
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'kg-btn';
        retryBtn.textContent = msg.retryButton;
        retryBtn.addEventListener('click', () => this.retryHandler?.());
        this.bodyEl.appendChild(retryBtn);
        break;
      }
      case 'recovery': {
        this.statusText.textContent = msg.recoveryTitle;
        const hint = document.createElement('p');
        hint.className = 'kg-hint';
        hint.textContent = msg.recoveryHint;
        this.bodyEl.appendChild(hint);

        const accBtn = document.createElement('button');
        accBtn.type = 'button';
        accBtn.className = 'kg-btn kg-btn-primary';
        accBtn.textContent = msg.accessibleButton;
        accBtn.addEventListener('click', () => {
          this.setState('accessible_pow');
          this.stepUpHandler?.('accessible_pow');
        });
        this.bodyEl.appendChild(accBtn);

        const recoveryUrl = this.getAttribute('recovery-url');
        if (recoveryUrl) {
          const link = document.createElement('a');
          link.className = 'kg-link';
          link.href = recoveryUrl;
          link.rel = 'noopener';
          link.textContent = msg.recoveryAction;
          this.bodyEl.appendChild(link);
        }
        break;
      }
    }
  }
}

export function registerKeroGuardElement(): void {
  if (typeof customElements !== 'undefined' && !customElements.get('kero-guard')) {
    customElements.define('kero-guard', KeroGuardElement);
  }
}
