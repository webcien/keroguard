import type { KeroGuardMessages } from './types.ts';

export const en: KeroGuardMessages = {
  regionLabel: 'KeroGuard security verification',
  idle: 'Ready to verify',
  verifying: 'Verifying securely…',
  verified: 'Verification complete',
  stepUpTitle: 'Additional confirmation with no time limit',
  accessibleButton: 'Use accessible verification without time limit',
  accessibleVerifying: 'Verifying in accessible mode without time limit…',
  motorTapPrompt: 'Select the button marked with number {target}',
  motorSliderPrompt: 'Move the selector to level {target} using the buttons',
  motorSlotLabel: 'Option {n}',
  motorDecrease: 'Decrease value',
  motorIncrease: 'Increase value',
  motorConfirm: 'Confirm selection',
  motorPosition: 'Current level {cur} of {max}',
  recoveryLink: 'Having trouble verifying?',
  recoveryTitle: 'Verification recovery',
  recoveryHint: 'You can complete an alternative verification with no time limit.',
  recoveryAction: 'Open alternative verification',
  retryButton: 'Try again',
  errorGeneric: 'Could not complete verification. Please try again.',
};
