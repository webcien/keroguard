<?php

declare(strict_types=1);

namespace KeroGuard\Client;

use JsonException;
use RuntimeException;

/**
 * Local offline PASETO `v4.public` (Ed25519) verifier compatible with PHP 8.3+.
 *
 * Allows protected sites to verify Hub-issued tokens locally using cached JWKS
 * from `/kg/public-key` without an outbound `/kg/siteverify` network hop.
 * Strictly avoids PHP 8.4/8.5/8.6 syntax per AGENTS.md Invariant 1.
 */
final class LocalPasetoVerifier
{
    private const HEADER_PUBLIC = 'v4.public.';
    private const ED25519_SIG_BYTES = 64;

    /** @var array<string, string> Map of kid => 32-byte raw Ed25519 public key */
    private array $publicKeysByKid = [];

    /** @var callable(string, int): bool|null Optional atomic jti consumer */
    private $jtiConsumer;

    /**
     * @param array{keys?: list<array<string, mixed>>} $jwks Decoded JSON from `/kg/public-key`
     * @param (callable(string, int): bool)|null $jtiConsumer Returns true if jti newly consumed, false if replay
     */
    public function __construct(array $jwks, ?callable $jtiConsumer = null)
    {
        if (!extension_loaded('sodium')) {
            throw new RuntimeException('ext-sodium is required for local PASETO v4.public verification.');
        }

        $keys = $jwks['keys'] ?? [];
        foreach ($keys as $jwk) {
            $kid = is_string($jwk['kid'] ?? null) ? $jwk['kid'] : '';
            $kty = is_string($jwk['kty'] ?? null) ? $jwk['kty'] : '';
            $crv = is_string($jwk['crv'] ?? null) ? $jwk['crv'] : '';
            $x = is_string($jwk['x'] ?? null) ? $jwk['x'] : '';
            if ($kid === '' || $kty !== 'OKP' || $crv !== 'Ed25519' || $x === '') {
                continue;
            }
            $rawPub = self::base64UrlDecode($x);
            if ($rawPub !== null && strlen($rawPub) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                $this->publicKeysByKid[$kid] = $rawPub;
            }
        }

        $this->jtiConsumer = $jtiConsumer;
    }

    public function verify(
        string $token,
        string $expectedSiteId,
        string $expectedAction,
        string $expectedOrigin,
        ?string $formHash = null,
        ?string $formSchemaHash = null,
        ?int $now = null,
    ): SiteVerifyResult {
        if (!str_starts_with($token, self::HEADER_PUBLIC)) {
            return $this->fail('invalid_token');
        }

        $parts = explode('.', $token);
        if (count($parts) !== 4 || $parts[0] !== 'v4' || $parts[1] !== 'public') {
            return $this->fail('invalid_token');
        }

        $body = self::base64UrlDecode($parts[2]);
        $footer = self::base64UrlDecode($parts[3]);
        if ($body === null || $footer === null || strlen($body) < self::ED25519_SIG_BYTES + 2) {
            return $this->fail('invalid_token');
        }

        try {
            $footerData = json_decode($footer, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->fail('invalid_token');
        }

        if (!is_array($footerData) || !is_string($footerData['kid'] ?? null) || ($footerData['v'] ?? null) !== 1) {
            return $this->fail('invalid_token');
        }

        $kid = $footerData['kid'];
        $pubKey = $this->publicKeysByKid[$kid] ?? null;
        if ($pubKey === null || $pubKey === '') {
            return $this->fail('unknown_kid');
        }

        $normalizedOrigin = self::normalizeOrigin($expectedOrigin);
        if ($normalizedOrigin === null) {
            return $this->fail('invalid_origin');
        }
        $originHash = self::base64UrlEncode(sodium_crypto_generichash($normalizedOrigin, '', 16));

        $message = substr($body, 0, -self::ED25519_SIG_BYTES);
        $signature = substr($body, -self::ED25519_SIG_BYTES);
        $implicit = 'kg:paseto:v1|' . $expectedSiteId . '|' . $originHash;
        $m2 = self::pae([self::HEADER_PUBLIC, $message, $footer, $implicit]);

        if (!sodium_crypto_sign_verify_detached($signature, $m2, $pubKey)) {
            return $this->fail('invalid_signature');
        }

        try {
            $claims = json_decode($message, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->fail('invalid_claims');
        }

        if (!is_array($claims)) {
            return $this->fail('invalid_claims');
        }

        $currentTime = $now ?? time();
        $jti = is_string($claims['jti'] ?? null) ? $claims['jti'] : '';
        $exp = is_int($claims['exp'] ?? null) ? $claims['exp'] : 0;
        $claimSiteId = is_string($claims['site_id'] ?? null) ? $claims['site_id'] : '';
        $claimAction = is_string($claims['action'] ?? null) ? $claims['action'] : '';
        $claimOriginHash = is_string($claims['origin_hash'] ?? null) ? $claims['origin_hash'] : '';

        if (
            $jti === ''
            || $exp < $currentTime
            || $claimSiteId !== $expectedSiteId
            || $claimAction !== $expectedAction
            || !hash_equals($originHash, $claimOriginHash)
        ) {
            return $this->fail('token_binding_mismatch');
        }

        $claimFormHash = is_string($claims['form_hash'] ?? null) ? $claims['form_hash'] : null;
        if ($claimFormHash !== null && ($formHash === null || !hash_equals($claimFormHash, $formHash))) {
            return $this->fail('form_hash_mismatch');
        }

        $claimSchemaHash = is_string($claims['form_schema_hash'] ?? null) ? $claims['form_schema_hash'] : null;
        if ($claimSchemaHash !== null && ($formSchemaHash === null || !hash_equals($claimSchemaHash, $formSchemaHash))) {
            return $this->fail('form_schema_mismatch');
        }

        if ($this->jtiConsumer !== null && !($this->jtiConsumer)($jti, $exp)) {
            return $this->fail('token_spent');
        }

        $verdictRaw = is_string($claims['verdict'] ?? null) ? $claims['verdict'] : 'deny';
        $verdict = Verdict::tryFrom($verdictRaw) ?? Verdict::Deny;
        $classification = is_string($claims['class'] ?? null) ? $claims['class'] : 'BOT_SCRIPT';
        $riskScore = is_numeric($claims['risk_score'] ?? null) ? (float) $claims['risk_score'] : 1.0;
        $monitorMode = ($claims['monitor_mode'] ?? false) === true;

        $reasons = [];
        if (isset($claims['reasons']) && is_array($claims['reasons'])) {
            foreach ($claims['reasons'] as $item) {
                if (is_string($item)) {
                    $reasons[] = $item;
                }
            }
        }

        return new SiteVerifyResult(
            valid: true,
            verdict: $verdict,
            classification: $classification,
            riskScore: $riskScore,
            reasons: $reasons,
            monitorMode: $monitorMode,
        );
    }

    private function fail(string $error): SiteVerifyResult
    {
        return new SiteVerifyResult(
            valid: false,
            verdict: Verdict::Deny,
            classification: 'BOT_SCRIPT',
            riskScore: 1.0,
            reasons: [$error],
            monitorMode: false,
            error: $error,
        );
    }

    private static function normalizeOrigin(string $origin): ?string
    {
        $parsed = parse_url(trim($origin));
        if (!is_array($parsed) || !isset($parsed['scheme'], $parsed['host'])) {
            return null;
        }
        $scheme = strtolower($parsed['scheme']);
        if ($scheme !== 'http' && $scheme !== 'https') {
            return null;
        }
        $host = strtolower($parsed['host']);
        $port = isset($parsed['port']) ? (int) $parsed['port'] : null;
        $defaultPort = $scheme === 'https' ? 443 : 80;
        if ($port !== null && $port !== $defaultPort) {
            return sprintf('%s://%s:%d', $scheme, $host, $port);
        }
        return sprintf('%s://%s', $scheme, $host);
    }

    /**
     * @param list<string> $pieces
     */
    private static function pae(array $pieces): string
    {
        $out = pack('P', count($pieces));
        foreach ($pieces as $piece) {
            $out .= pack('P', strlen($piece)) . $piece;
        }
        return $out;
    }

    private static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $encoded): ?string
    {
        if ($encoded === '') {
            return '';
        }
        $norm = strtr($encoded, '-_', '+/');
        $pad = (4 - (strlen($norm) % 4)) % 4;
        $bin = base64_decode($norm . str_repeat('=', $pad), true);
        return $bin === false ? null : $bin;
    }
}
