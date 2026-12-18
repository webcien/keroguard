<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use SensitiveParameter;
use KeroGuard\Protocol;

final readonly class HealthHandler
{
    public function __construct(
        #[SensitiveParameter]
        private string $adminKey,
        private string $storageMode,
        private int $tenantCount,
    ) {}

    /**
     * @return array{statusCode: int, body: array<string, mixed>}
     */
    public function handle(?string $authorizationHeader): array
    {
        if ($this->adminKey === '' || $authorizationHeader === null) {
            return [
                'statusCode' => 401,
                'body' => ['v' => Protocol::VERSION, 'error' => 'unauthorized'],
            ];
        }

        if (!str_starts_with($authorizationHeader, 'Bearer ')) {
            return [
                'statusCode' => 401,
                'body' => ['v' => Protocol::VERSION, 'error' => 'unauthorized'],
            ];
        }

        $provided = substr($authorizationHeader, 7);
        if (!hash_equals($this->adminKey, $provided)) {
            return [
                'statusCode' => 401,
                'body' => ['v' => Protocol::VERSION, 'error' => 'unauthorized'],
            ];
        }

        return [
            'statusCode' => 200,
            'body' => [
                'v' => Protocol::VERSION,
                'status' => 'ok',
                'storage' => $this->storageMode,
                'tenants' => $this->tenantCount,
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'adminKey' => '[REDACTED]',
            'storageMode' => $this->storageMode,
            'tenantCount' => $this->tenantCount,
        ];
    }
}
