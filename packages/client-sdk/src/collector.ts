/**
 * Privacy-safe quantized event collector (`PROTOCOL_V1 §5`).
 *
 * Strict privacy invariants (AGENTS.md Invariants 2 & 9):
 * - NEVER reads `event.key`, `event.code`, typed text, input values, or absolute screen coordinates.
 * - NEVER computes kinematic scores or risk features on the client.
 * - Captures ONLY quantized relative deltas (`dtMs`, `dxQ`, `dyQ`), event type/flags, and
 *   normalized target bounding-box coordinates (`relXQ8`, `relYQ8`), capped at 400 events.
 */

export const EVENT_POINTERMOVE = 0;
export const EVENT_POINTERDOWN = 1;
export const EVENT_POINTERUP = 2;
export const EVENT_CLICK = 3;
export const EVENT_FOCUS = 4;
export const EVENT_BLUR = 5;
export const EVENT_INPUT_META = 6;
export const EVENT_SCROLL = 7;
export const EVENT_KEYDOWN_META = 8;
export const EVENT_VISIBILITY = 9;

export interface QuantizedEvent {
  readonly type: number;
  readonly isTrusted: boolean;
  readonly pointerType: number;
  readonly coalesced: boolean;
  readonly dtMs: number;
  readonly dxQ: number;
  readonly dyQ: number;
  readonly relXQ8: number;
  readonly relYQ8: number;
}

export interface TraceSnapshot {
  readonly flags: number;
  readonly durationMs: number;
  readonly events: readonly QuantizedEvent[];
}

export interface EventCollector {
  snapshot: () => TraceSnapshot;
  stop: () => void;
}

const MAX_COLLECTED_EVENTS = 400;

function mapPointerType(raw?: string): number {
  if (raw === 'mouse') return 1;
  if (raw === 'touch') return 2;
  if (raw === 'pen') return 3;
  return 0;
}

function normalizedTargetPos(ev: Event, clientX: number, clientY: number): [number, number] {
  const target = ev.target;
  if (!(target instanceof Element)) {
    return [255, 255];
  }
  const rect = target.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) {
    return [255, 255];
  }
  const rx = Math.max(0, Math.min(254, Math.round(((clientX - rect.left) / rect.width) * 254)));
  const ry = Math.max(0, Math.min(254, Math.round(((clientY - rect.top) / rect.height) * 254)));
  return [rx, ry];
}

/**
 * Packs `QuantizedEvent[]` into 16-byte little-endian records matching Rust `kg_encode_events`.
 */
export function packEventsForWasm(events: readonly QuantizedEvent[]): Uint8Array {
  const count = Math.min(events.length, MAX_COLLECTED_EVENTS);
  const buf = new ArrayBuffer(count * 16);
  const dv = new DataView(buf);
  for (let i = 0; i < count; i++) {
    const ev = events[i];
    if (!ev) continue;
    const off = i * 16;
    const typeFlags =
      (ev.type & 0x0f) |
      (ev.isTrusted ? 0x10 : 0) |
      ((ev.pointerType & 0x03) << 5) |
      (ev.coalesced ? 0x80 : 0);
    dv.setUint8(off, typeFlags);
    dv.setUint8(off + 1, ev.relXQ8 & 0xff);
    dv.setUint8(off + 2, ev.relYQ8 & 0xff);
    dv.setUint8(off + 3, 0);
    dv.setUint32(off + 4, Math.max(0, Math.round(ev.dtMs)) >>> 0, true);
    dv.setInt32(off + 8, Math.round(ev.dxQ) | 0, true);
    dv.setInt32(off + 12, Math.round(ev.dyQ) | 0, true);
  }
  return new Uint8Array(buf);
}

/**
 * Attaches passive quantized event listeners to `root` (typically a `<form>` or `document`).
 */
export function createCollector(root: EventTarget): EventCollector {
  const startedAt = performance.now();
  let lastTs = startedAt;
  let lastX: number | null = null;
  let lastY: number | null = null;
  let autofillDetected = false;
  const events: QuantizedEvent[] = [];

  const reducedMotion =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const touchCapable = typeof navigator !== 'undefined' && (navigator.maxTouchPoints ?? 0) > 0;

  const push = (
    type: number,
    isTrusted: boolean,
    pointerType: number,
    coalesced: boolean,
    ts: number,
    dxQ: number,
    dyQ: number,
    relXQ8 = 255,
    relYQ8 = 255,
  ): void => {
    if (events.length >= MAX_COLLECTED_EVENTS) return;
    const dtMs = Math.max(0, Math.round(ts - lastTs));
    lastTs = ts;
    events.push({ type, isTrusted, pointerType, coalesced, dtMs, dxQ, dyQ, relXQ8, relYQ8 });
  };

  const recordPointerMove = (ev: PointerEvent, coalesced: boolean): void => {
    const x = ev.clientX;
    const y = ev.clientY;
    const dxQ = lastX === null ? 0 : Math.round((x - lastX) / 2);
    const dyQ = lastY === null ? 0 : Math.round((y - lastY) / 2);
    lastX = x;
    lastY = y;
    push(EVENT_POINTERMOVE, Boolean(ev.isTrusted), mapPointerType(ev.pointerType), coalesced, ev.timeStamp || performance.now(), dxQ, dyQ);
  };

  const onPointerMove = (ev: Event): void => {
    const pe = ev as PointerEvent;
    const coalescedList = typeof pe.getCoalescedEvents === 'function' ? pe.getCoalescedEvents() : [];
    if (coalescedList.length > 1) {
      for (let i = 0; i < coalescedList.length; i++) {
        const sub = coalescedList[i];
        if (sub) recordPointerMove(sub, i < coalescedList.length - 1);
      }
      return;
    }
    recordPointerMove(pe, false);
  };

  const onPointerButton = (type: number) => (ev: Event): void => {
    const pe = ev as PointerEvent;
    const [rx, ry] = normalizedTargetPos(ev, pe.clientX, pe.clientY);
    lastX = pe.clientX;
    lastY = pe.clientY;
    push(type, Boolean(ev.isTrusted), mapPointerType(pe.pointerType), false, ev.timeStamp || performance.now(), 0, 0, rx, ry);
  };

  const onPointerDown = onPointerButton(EVENT_POINTERDOWN);
  const onPointerUp = onPointerButton(EVENT_POINTERUP);

  const onClick = (ev: Event): void => {
    const me = ev as MouseEvent;
    const [rx, ry] = normalizedTargetPos(ev, me.clientX, me.clientY);
    const ptrType = me.detail === 0 ? 0 : 1;
    push(EVENT_CLICK, Boolean(ev.isTrusted), ptrType, false, ev.timeStamp || performance.now(), 0, 0, rx, ry);
  };

  const onFocus = (ev: Event): void => {
    push(EVENT_FOCUS, Boolean(ev.isTrusted), 0, false, performance.now(), 0, 0);
  };

  const onBlur = (ev: Event): void => {
    push(EVENT_BLUR, Boolean(ev.isTrusted), 0, false, performance.now(), 0, 0);
  };

  const onInput = (ev: Event): void => {
    // NEVER read input value or typed data; check only inputType metadata for autofill
    const ie = ev as InputEvent;
    if (ie.inputType === 'insertReplacementText' || ie.inputType === undefined) {
      autofillDetected = true;
    }
    push(EVENT_INPUT_META, Boolean(ev.isTrusted), 0, false, performance.now(), 0, 0);
  };

  const onKeyDown = (ev: Event): void => {
    // NEVER read event.key or event.code (privacy invariant)
    push(EVENT_KEYDOWN_META, Boolean(ev.isTrusted), 0, false, performance.now(), 0, 0);
  };

  const onScroll = (ev: Event): void => {
    push(EVENT_SCROLL, Boolean(ev.isTrusted), 0, false, performance.now(), 0, 0);
  };

  const passive: AddEventListenerOptions = { passive: true };
  root.addEventListener('pointermove', onPointerMove, passive);
  root.addEventListener('pointerdown', onPointerDown, passive);
  root.addEventListener('pointerup', onPointerUp, passive);
  root.addEventListener('click', onClick, passive);
  root.addEventListener('focusin', onFocus, passive);
  root.addEventListener('focusout', onBlur, passive);
  root.addEventListener('input', onInput, passive);
  root.addEventListener('keydown', onKeyDown, passive);
  root.addEventListener('scroll', onScroll, passive);

  return {
    snapshot: (): TraceSnapshot => ({
      flags: (reducedMotion ? 1 : 0) | (touchCapable ? 2 : 0) | (autofillDetected ? 4 : 0),
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
      events: events.slice(),
    }),
    stop: (): void => {
      root.removeEventListener('pointermove', onPointerMove);
      root.removeEventListener('pointerdown', onPointerDown);
      root.removeEventListener('pointerup', onPointerUp);
      root.removeEventListener('click', onClick);
      root.removeEventListener('focusin', onFocus);
      root.removeEventListener('focusout', onBlur);
      root.removeEventListener('input', onInput);
      root.removeEventListener('keydown', onKeyDown);
      root.removeEventListener('scroll', onScroll);
    },
  };
}
