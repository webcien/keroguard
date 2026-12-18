<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

/**
 * Single quantized trace event decoded from PROTOCOL_V1 §5 binary format.
 * Contains NO keystrokes, NO text, and NO absolute screen coordinates.
 */
final readonly class TraceEvent
{
    public const int TYPE_POINTERMOVE = 0;
    public const int TYPE_POINTERDOWN = 1;
    public const int TYPE_POINTERUP = 2;
    public const int TYPE_CLICK = 3;
    public const int TYPE_FOCUS = 4;
    public const int TYPE_BLUR = 5;
    public const int TYPE_INPUT_META = 6;
    public const int TYPE_SCROLL = 7;
    public const int TYPE_KEYDOWN_META = 8;
    public const int TYPE_VISIBILITY = 9;

    public const int POINTER_UNKNOWN = 0;
    public const int POINTER_MOUSE = 1;
    public const int POINTER_TOUCH = 2;
    public const int POINTER_PEN = 3;

    public function __construct(
        public int $type,
        public bool $isTrusted,
        public int $pointerType,
        public bool $coalesced,
        public int $dtMs,
        public int $dxQ,
        public int $dyQ,
        public int $relXQ8,
        public int $relYQ8,
    ) {}
}
