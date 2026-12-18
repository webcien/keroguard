<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

/**
 * Anonymous visitor subgroup for Shadow Mode distribution auditing (zero PII).
 */
enum Subgroup: string
{
    case DesktopPointer = 'desktop_pointer';
    case TouchMobile = 'touch_mobile';
    case KeyboardAt = 'keyboard_at';
    case Autofill = 'autofill';
    case Unknown = 'unknown';
}
