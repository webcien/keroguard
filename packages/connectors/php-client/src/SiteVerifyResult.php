<?php

declare(strict_types=1);

namespace KeroGuard\Client;

final readonly class SiteVerifyResult
{
    /**
     * @param list<string> $reasons
     */
    public function __construct(
        public bool $valid,
        public Verdict $verdict,
        public string $classification,
        public float $riskScore,
        public array $reasons,
        public bool $monitorMode,
        public bool $failOpenTriggered = false,
        public ?string $error = null,
    ) {}

    public function shouldAllow(): bool
    {
        return $this->verdict === Verdict::Allow;
    }

    public function isHoneypot(): bool
    {
        return $this->verdict === Verdict::Honeypot;
    }
}
