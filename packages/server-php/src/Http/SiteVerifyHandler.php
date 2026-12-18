<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use JsonException;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\ChallengeMac;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PasetoV4;
use KeroGuard\Protocol;
use KeroGuard\Storage\SecurityStoreInterface;

/**
 * Server-to-Server `POST /kg/siteverify` handler.
 *
 * Authenticates `Authorization: Bearer <site_secret>`, decrypts the opaque PASETO v4.local token,
 * verifies `site_id`, `origin_hash`, `action`, `form_hash`/`form_schema_hash`, and atomically
 * consumes `jti` in `spent_tokens`.
 */
final readonly class SiteVerifyHandler
{
    public function __construct(
        private TenantRegistry $tenants,
        private KeyRing $keyRing,
        private SecurityStoreInterface $store,
    ) {}

    public function handle(string $rawBody, ?string $authorizationHeader, ?int $now = null): HttpResponse
    {
        if (strlen($rawBody) > Protocol::MAX_PAYLOAD_BYTES) {
            return new HttpResponse(413, ['v' => Protocol::VERSION, 'error' => 'payload_too_large']);
        }

        if ($authorizationHeader === null || !str_starts_with($authorizationHeader, 'Bearer ')) {
            return new HttpResponse(401, ['v' => Protocol::VERSION, 'valid' => false, 'error' => 'unauthorized']);
        }

        $plainSecret = substr($authorizationHeader, 7);
        $site = $this->tenants->authenticateSecret($plainSecret);
        if ($site === null) {
            return new HttpResponse(401, ['v' => Protocol::VERSION, 'valid' => false, 'error' => 'unauthorized']);
        }

        try {
            $data = json_decode($rawBody, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'valid' => false, 'error' => 'invalid_json']);
        }

        if (!is_array($data) || ($data['v'] ?? null) !== Protocol::VERSION) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'valid' => false, 'error' => 'unsupported_version']);
        }

        $token = is_string($data['token'] ?? null) ? $data['token'] : '';
        $expectedAction = is_string($data['expectedAction'] ?? null) ? $data['expectedAction'] : '';
        $expectedOrigin = is_string($data['expectedOrigin'] ?? null) ? $data['expectedOrigin'] : '';
        $formHash = is_string($data['formHash'] ?? null) && $data['formHash'] !== '' ? $data['formHash'] : null;
        $formSchemaHash = is_string($data['formSchemaHash'] ?? null) && $data['formSchemaHash'] !== ''
            ? $data['formSchemaHash']
            : null;

        $normalizedOrigin = OriginValidator::normalize($expectedOrigin);
        if ($token === '' || $expectedAction === '' || $normalizedOrigin === null) {
            return $this->invalid('invalid_parameters');
        }

        $originHash = ChallengeMac::originHash($normalizedOrigin);
        $claims = PasetoV4::decryptLocal(
            $token,
            fn (string $kid): ?string => $this->keyRing->hasKid($kid)
                ? $this->keyRing->derivePasetoLocalKey($site->siteId, $kid)
                : null,
            $site->siteId,
            $originHash,
        );

        if ($claims === null) {
            return $this->invalid('invalid_token');
        }

        $currentTime = $now ?? time();
        $jti = is_string($claims['jti'] ?? null) ? $claims['jti'] : '';
        $exp = is_int($claims['exp'] ?? null) ? $claims['exp'] : 0;
        $iat = is_int($claims['iat'] ?? null) ? $claims['iat'] : 0;
        $claimSiteId = is_string($claims['site_id'] ?? null) ? $claims['site_id'] : '';
        $claimAction = is_string($claims['action'] ?? null) ? $claims['action'] : '';
        $claimOriginHash = is_string($claims['origin_hash'] ?? null) ? $claims['origin_hash'] : '';

        if (
            $jti === ''
            || $exp < $currentTime
            || $claimSiteId !== $site->siteId
            || $claimAction !== $expectedAction
            || !hash_equals($originHash, $claimOriginHash)
        ) {
            return $this->invalid('token_binding_mismatch');
        }

        $claimFormHash = is_string($claims['form_hash'] ?? null) ? $claims['form_hash'] : null;
        if ($claimFormHash !== null && ($formHash === null || !hash_equals($claimFormHash, $formHash))) {
            return $this->invalid('form_hash_mismatch');
        }

        $claimSchemaHash = is_string($claims['form_schema_hash'] ?? null) ? $claims['form_schema_hash'] : null;
        if ($claimSchemaHash !== null && ($formSchemaHash === null || !hash_equals($claimSchemaHash, $formSchemaHash))) {
            return $this->invalid('form_schema_mismatch');
        }

        // Single atomic INSERT in spent_tokens (zero TOCTOU)
        if (!$this->store->consumeToken($site->siteId, $jti, $exp, $currentTime)) {
            return $this->invalid('token_spent');
        }

        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'valid' => true,
                'verdict' => is_string($claims['verdict'] ?? null) ? $claims['verdict'] : 'deny',
                'class' => is_string($claims['class'] ?? null) ? $claims['class'] : 'BOT_SCRIPT',
                'riskScore' => is_numeric($claims['risk_score'] ?? null) ? (float) $claims['risk_score'] : 1.0,
                'reasons' => is_array($claims['reasons'] ?? null) ? array_values($claims['reasons']) : [],
                'monitorMode' => ($claims['monitor_mode'] ?? false) === true,
                'evaluatedAt' => $iat,
            ],
            headers: ['Cache-Control' => 'no-store'],
        );
    }

    private function invalid(string $error): HttpResponse
    {
        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'valid' => false,
                'verdict' => 'deny',
                'error' => $error,
            ],
            headers: ['Cache-Control' => 'no-store'],
        );
    }
}
