<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

/**
 * Server-side context assembled strictly AFTER cheap->expensive checks & PoW verification.
 * The decoded event trace lives ONLY in RAM for this request and is never persisted.
 */
final readonly class ServerContext
{
    public function __construct(
        public bool $powValid,
        public int $serverDurationMs,
        public ?int $declaredPowMs = null,
        public bool $honeypotFilled = false,
        public ?string $signedAgentId = null,
        public ?DecodedTrace $trace = null,
        public bool $traceMalformed = false,
        public int $fieldCount = 0,
        public ?string $verifiedStepUpMode = null,
    ) {}
}
