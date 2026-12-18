<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

final readonly class DecodedTrace
{
    /**
     * @param list<TraceEvent> $events
     */
    public function __construct(
        public bool $reducedMotion,
        public bool $touchCapable,
        public bool $autofillDetected,
        public int $durationMs,
        public array $events,
    ) {}
}
