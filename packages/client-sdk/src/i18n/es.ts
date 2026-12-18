import type { KeroGuardMessages } from './types.ts';

export const es: KeroGuardMessages = {
  regionLabel: 'Verificación de seguridad KeroGuard',
  idle: 'Listo para verificar',
  verifying: 'Verificando de forma segura…',
  verified: 'Verificación completada',
  stepUpTitle: 'Confirmación adicional sin límite de tiempo',
  accessibleButton: 'Usar verificación accesible sin límite de tiempo',
  accessibleVerifying: 'Verificando en modo accesible sin límite de tiempo…',
  motorTapPrompt: 'Selecciona el botón marcado con el número {target}',
  motorSliderPrompt: 'Ajusta el selector al nivel {target} usando los botones',
  motorSlotLabel: 'Opción {n}',
  motorDecrease: 'Disminuir valor',
  motorIncrease: 'Aumentar valor',
  motorConfirm: 'Confirmar selección',
  motorPosition: 'Nivel actual {cur} de {max}',
  recoveryLink: '¿Tienes problemas para verificar?',
  recoveryTitle: 'Recuperación ante bloqueo',
  recoveryHint: 'Puedes completar una verificación alternativa sin límite de tiempo.',
  recoveryAction: 'Abrir verificación alternativa',
  retryButton: 'Intentar de nuevo',
  errorGeneric: 'No se pudo completar la verificación. Intenta de nuevo.',
};
