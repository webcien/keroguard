<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * Verifier for IETF Web Bot Auth (RFC 9421 HTTP Message Signatures over Ed25519).
 *
 * Security rules per AGENTS.md & `.agents/rules/security-crypto-apache.md`:
 * - NEVER trusts `User-Agent` or unverified IP ranges.
 * - Verifies cryptographic Ed25519 signatures strictly against admin-authorized public keys.
 * - Requires `@authority` in covered components and bounded signature lifetime (`<= 600 s`).
 */
final readonly class WebBotAuthVerifier
{
    private const int MAX_SIGNATURE_LIFETIME_SECONDS = 600;
    private const string REQUIRED_TAG = 'web-bot-auth';

    /**
     * @param array<string, array{agentId: string, publicKey: string}> $authorizedKeys Map of keyid => {agentId, 32-byte Ed25519 publicKey}
     */
    public function __construct(
        private array $authorizedKeys = [],
    ) {
        foreach ($this->authorizedKeys as $keyId => $entry) {
            if ($keyId === '' || $entry['agentId'] === '' || strlen($entry['publicKey']) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                throw new InvalidArgumentException('Invalid authorized Web Bot Auth key entry.');
            }
        }
    }

    /**
     * Verifies RFC 9421 `Signature-Input` and `Signature` headers.
     * Returns the verified authorized `agentId`, or `null` if unsigned/invalid/unauthorized.
     *
     * @param array<string, string> $headers Lowercase header map (e.g. `['signature-input' => ..., 'signature' => ..., 'signature-agent' => ...]`)
     */
    public function verify(array $headers, string $authority, ?int $now = null): ?string
    {
        $sigInput = $headers['signature-input'] ?? '';
        $sigHeader = $headers['signature'] ?? '';
        if ($sigInput === '' || $sigHeader === '' || $authority === '') {
            return null;
        }

        // Parse `<label>=(<components>);<params>`
        if (preg_match('/^([a-z0-9_-]+)=(\(([^)]*)\)(;.+))$/i', trim($sigInput), $m) !== 1) {
            return null;
        }
        $label = $m[1];
        $sigParams = $m[2];
        $compListRaw = trim($m[3]);
        $paramsRaw = $m[4];

        // Extract covered component identifiers (quoted strings)
        if ($compListRaw === '' || preg_match_all('/"([^"]+)"/', $compListRaw, $compMatches) === false) {
            return null;
        }
        $components = $compMatches[1];
        if (!in_array('@authority', $components, true)) {
            return null;
        }

        // Parse signature parameters
        $keyId = self::extractStringParam($paramsRaw, 'keyid');
        $alg = self::extractStringParam($paramsRaw, 'alg');
        $tag = self::extractStringParam($paramsRaw, 'tag');
        $created = self::extractIntParam($paramsRaw, 'created');
        $expires = self::extractIntParam($paramsRaw, 'expires');

        if (
            $keyId === null
            || $alg !== 'ed25519'
            || $tag !== self::REQUIRED_TAG
            || $created === null
            || $expires === null
            || !isset($this->authorizedKeys[$keyId])
        ) {
            return null;
        }

        $ts = $now ?? time();
        if ($expires < $created || ($expires - $created) > self::MAX_SIGNATURE_LIFETIME_SECONDS) {
            return null;
        }
        if ($ts < ($created - 5) || $ts > $expires) {
            return null;
        }

        // Parse `Signature: <label>=:<base64>:`
        $sigPattern = '/(?:^|,\s*)' . preg_quote($label, '/') . '=:([A-Za-z0-9+\/=]+):/';
        if (preg_match($sigPattern, trim($sigHeader), $sm) !== 1) {
            return null;
        }
        $sigBytes = base64_decode($sm[1], true);
        if ($sigBytes === false || strlen($sigBytes) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }

        $sigBase = self::buildSignatureBase($components, $headers, $authority, $sigParams);
        if ($sigBase === null) {
            return null;
        }

        $entry = $this->authorizedKeys[$keyId];
        if (!sodium_crypto_sign_verify_detached($sigBytes, $sigBase, $entry['publicKey'])) {
            return null;
        }

        return $entry['agentId'];
    }

    /**
     * Helper to sign a request according to RFC 9421 + IETF Web Bot Auth (for clients & tests).
     *
     * @param list<string> $components
     * @param array<string, string> $headers Lowercase header values for non-derived components
     * @return array{signature-input: string, signature: string}
     */
    public static function signHeaders(
        #[SensitiveParameter]
        string $ed25519SecretKey,
        string $keyId,
        string $authority,
        array $components,
        array $headers,
        int $created,
        int $expires,
        string $label = 'sig1',
    ): array {
        $quoted = array_map(static fn (string $c): string => '"' . $c . '"', $components);
        $sigParams = sprintf(
            '(%s);created=%d;expires=%d;keyid="%s";alg="ed25519";tag="%s"',
            implode(' ', $quoted),
            $created,
            $expires,
            $keyId,
            self::REQUIRED_TAG,
        );

        $sigBase = self::buildSignatureBase($components, $headers, $authority, $sigParams);
        if ($sigBase === null) {
            throw new InvalidArgumentException('Missing required component value for Web Bot Auth signing.');
        }

        if ($ed25519SecretKey === '') {
            throw new InvalidArgumentException('Ed25519 secret key cannot be empty.');
        }
        $signature = sodium_crypto_sign_detached($sigBase, $ed25519SecretKey);
        return [
            'signature-input' => $label . '=' . $sigParams,
            'signature' => $label . '=:' . base64_encode($signature) . ':',
        ];
    }

    /**
     * @param list<string> $components
     * @param array<string, string> $headers
     */
    private static function buildSignatureBase(
        array $components,
        array $headers,
        string $authority,
        string $sigParams,
    ): ?string {
        $lines = [];
        foreach ($components as $comp) {
            if ($comp === '@authority') {
                $val = strtolower(trim($authority));
            } else {
                $lower = strtolower($comp);
                if (!isset($headers[$lower])) {
                    return null;
                }
                $val = trim($headers[$lower]);
            }
            $lines[] = sprintf('"%s": %s', $comp, $val);
        }
        $lines[] = '"@signature-params": ' . $sigParams;
        return implode("\n", $lines);
    }

    private static function extractStringParam(string $paramsRaw, string $name): ?string
    {
        if (preg_match('/;' . preg_quote($name, '/') . '="([^"]+)"/', $paramsRaw, $m) === 1) {
            return $m[1];
        }
        return null;
    }

    private static function extractIntParam(string $paramsRaw, string $name): ?int
    {
        if (preg_match('/;' . preg_quote($name, '/') . '=(\d+)/', $paramsRaw, $m) === 1) {
            return (int) $m[1];
        }
        return null;
    }
}
