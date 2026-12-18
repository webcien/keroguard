<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use KeroGuard\Crypto\KeyRing;

/**
 * Public cacheable `GET /kg/public-key` endpoint exposing Ed25519 JWKS with `kid` rotation.
 */
final readonly class PublicKeyHandler
{
    public function __construct(
        private KeyRing $keyRing,
    ) {}

    public function handle(?string $ifNoneMatch = null): HttpResponse
    {
        $jwks = $this->keyRing->publicKeysJwks();
        $json = json_encode($jwks, JSON_THROW_ON_ERROR);
        $etag = '"' . substr(hash('sha256', $json), 0, 16) . '"';

        $headers = [
            'Cache-Control' => 'public, max-age=300',
            'ETag' => $etag,
            'Access-Control-Allow-Origin' => '*',
        ];

        if ($ifNoneMatch !== null && trim($ifNoneMatch) === $etag) {
            return new HttpResponse(304, null, $headers);
        }

        return new HttpResponse(200, $jwks, $headers);
    }
}
