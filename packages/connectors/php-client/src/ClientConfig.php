<?php

declare(strict_types=1);

namespace KeroGuard\Client;

use InvalidArgumentException;
use SensitiveParameter;

final readonly class ClientConfig
{
    /**
     * @param array<string, bool> $failOpenByAction Map of action => true (fail-open) | false (fail-closed)
     */
    public function __construct(
        public string $hubBaseUrl,
        #[SensitiveParameter]
        public string $siteSecret,
        public int $timeoutMs = 1500,
        public int $connectTimeoutMs = 800,
        public array $failOpenByAction = [],
    ) {
        if ($this->hubBaseUrl === '' || $this->siteSecret === '') {
            throw new InvalidArgumentException('hubBaseUrl and siteSecret must not be empty.');
        }
        if ($this->timeoutMs < 100 || $this->timeoutMs > 1500) {
            throw new InvalidArgumentException('timeoutMs must be between 100 and 1500 ms.');
        }
        if ($this->connectTimeoutMs < 50 || $this->connectTimeoutMs > 800) {
            throw new InvalidArgumentException('connectTimeoutMs must be between 50 and 800 ms.');
        }
    }

    public function isFailOpenFor(string $action): bool
    {
        return $this->failOpenByAction[$action] ?? false;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'hubBaseUrl' => $this->hubBaseUrl,
            'siteSecret' => '[REDACTED]',
            'timeoutMs' => $this->timeoutMs,
            'connectTimeoutMs' => $this->connectTimeoutMs,
            'failOpenByAction' => $this->failOpenByAction,
        ];
    }
}
