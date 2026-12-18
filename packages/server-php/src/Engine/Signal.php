<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

final readonly class Signal
{
    /**
     * @param array<string, scalar|null> $evidence
     */
    public function __construct(
        public string $code,
        public float $logOdds,
        public array $evidence = [],
    ) {}
}
