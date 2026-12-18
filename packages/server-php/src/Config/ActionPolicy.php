<?php

declare(strict_types=1);

namespace KeroGuard\Config;

final readonly class ActionPolicy
{
    public function __construct(
        public string $action,
        public float $allowThreshold = 0.45,
        public float $blockThreshold = 0.80,
        public float $priorLogOdds = -1.2,
        public bool $monitorMode = true,
        public bool $failOpen = false,
        public bool $honeypotOnHighRisk = true,
        public string $signedAgentPolicy = 'require_human',
    ) {}
}
