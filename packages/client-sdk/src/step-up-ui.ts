import type { KeroGuardMessages } from './i18n/types.ts';

/**
 * WCAG 2.2 AA step-up UI renderer inside `<kero-guard>` Shadow DOM:
 * - 2.2.1 Timing Adjustable: Accessible Cost Path (extended PoW) has ZERO time windows.
 * - 2.5.1 Pointer Gestures / 2.5.7 Dragging Movements: All rotating motor micro-challenges
 *   are 100% single-pointer & keyboard operable without dragging.
 * - 2.3.1 Three Flashes: Zero animations > 3 Hz; respects `prefers-reduced-motion`.
 * - 3.3.8 Accessible Authentication: No cognitive puzzles; visible recovery path always present.
 */

export interface MotorSpec {
  readonly variant: 'single_tap_target' | 'step_slider_buttons';
  readonly target: number;
  readonly slots: number;
}

export interface StepUpCallbacks {
  readonly onAccessiblePow: () => void;
  readonly onMotorSelect: (selectedIndex: number) => void;
}

function fmt(tpl: string, vars: Record<string, string | number>): string {
  let out = tpl;
  for (const [k, v] of Object.entries(vars)) {
    out = out.replace(`{${k}}`, String(v));
  }
  return out;
}

export function renderStepUpControls(
  container: HTMLElement,
  msg: KeroGuardMessages,
  spec: MotorSpec,
  cb: StepUpCallbacks,
): void {
  container.textContent = '';

  const title = document.createElement('p');
  title.className = 'kg-sub';
  title.textContent = msg.stepUpTitle;
  container.appendChild(title);

  // 1) First-class Accessible Cost Path button (always visible at top level, zero time limit)
  const accBtn = document.createElement('button');
  accBtn.type = 'button';
  accBtn.className = 'kg-btn kg-btn-primary';
  accBtn.textContent = msg.accessibleButton;
  accBtn.addEventListener('click', cb.onAccessiblePow);
  container.appendChild(accBtn);

  // 2) Optional rotating single-pointer no-drag motor micro-challenge (WCAG 2.5.7 / 2.5.1)
  const motorBox = document.createElement('div');
  motorBox.className = 'kg-motor';
  const targetHuman = spec.target + 1;
  const maxSlots = Math.max(3, Math.min(7, spec.slots));

  if (spec.variant === 'step_slider_buttons') {
    const prompt = document.createElement('p');
    prompt.className = 'kg-prompt';
    prompt.id = 'kg-motor-prompt';
    prompt.textContent = fmt(msg.motorSliderPrompt, { target: targetHuman });
    motorBox.appendChild(prompt);

    let current = 0;
    const controls = document.createElement('div');
    controls.className = 'kg-row';
    controls.setAttribute('role', 'group');
    controls.setAttribute('aria-labelledby', 'kg-motor-prompt');

    const status = document.createElement('span');
    status.className = 'kg-pos';
    status.setAttribute('aria-live', 'polite');

    const decBtn = document.createElement('button');
    decBtn.type = 'button';
    decBtn.className = 'kg-btn kg-slot';
    decBtn.textContent = '−';
    decBtn.setAttribute('aria-label', msg.motorDecrease);

    const incBtn = document.createElement('button');
    incBtn.type = 'button';
    incBtn.className = 'kg-btn kg-slot';
    incBtn.textContent = '+';
    incBtn.setAttribute('aria-label', msg.motorIncrease);

    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = 'kg-btn';
    confirmBtn.textContent = msg.motorConfirm;

    const sync = (): void => {
      status.textContent = fmt(msg.motorPosition, { cur: current + 1, max: maxSlots });
      decBtn.disabled = current <= 0;
      incBtn.disabled = current >= maxSlots - 1;
    };

    decBtn.addEventListener('click', () => {
      if (current > 0) {
        current--;
        sync();
      }
    });
    incBtn.addEventListener('click', () => {
      if (current < maxSlots - 1) {
        current++;
        sync();
      }
    });
    confirmBtn.addEventListener('click', () => cb.onMotorSelect(current));

    sync();
    controls.append(decBtn, status, incBtn, confirmBtn);
    motorBox.appendChild(controls);
  } else {
    const prompt = document.createElement('p');
    prompt.className = 'kg-prompt';
    prompt.id = 'kg-motor-prompt';
    prompt.textContent = fmt(msg.motorTapPrompt, { target: targetHuman });
    motorBox.appendChild(prompt);

    const row = document.createElement('div');
    row.className = 'kg-row';
    row.setAttribute('role', 'group');
    row.setAttribute('aria-labelledby', 'kg-motor-prompt');

    for (let i = 0; i < maxSlots; i++) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = i === spec.target ? 'kg-btn kg-slot kg-slot-target' : 'kg-btn kg-slot';
      btn.textContent = i === spec.target ? `[${i + 1}]` : String(i + 1);
      btn.setAttribute('aria-label', fmt(msg.motorSlotLabel, { n: i + 1 }));
      btn.addEventListener('click', () => cb.onMotorSelect(i));
      row.appendChild(btn);
    }
    motorBox.appendChild(row);
  }

  container.appendChild(motorBox);
}
