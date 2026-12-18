<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

use Time\Duration;
use KeroGuard\Exception\VerificationDeniedException;

final readonly class VerificationResult
{
    /**
     * @param list<string> $reasons
     */
    public function __construct(
        public Verdict $verdict,
        public TrafficClass $classification,
        public float $riskScore,
        public array $reasons,
        public int $evaluatedAt,
        public Duration $elapsed,
        public bool $monitorMode = false,
    ) {}

    public function assertAllowed(): void
    {
        if ($this->verdict !== Verdict::Allow) {
            throw new VerificationDeniedException($this);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'verdict' => $this->verdict->value,
            'classification' => $this->classification->value,
            'riskScore' => round($this->riskScore, 4),
            'reasons' => $this->reasons,
            'evaluatedAt' => $this->evaluatedAt,
            'elapsedMs' => ($this->elapsed->seconds * 1000) + intdiv($this->elapsed->nanoseconds, 1_000_000),
            'monitorMode' => $this->monitorMode,
        ];
    }
}
