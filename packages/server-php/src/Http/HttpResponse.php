<?php

declare(strict_types=1);

namespace KeroGuard\Http;

final readonly class HttpResponse
{
    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $body
     */
    public function __construct(
        public int $statusCode,
        public ?array $body = null,
        public array $headers = [],
    ) {}
}
