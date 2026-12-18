<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use InvalidArgumentException;
use JsonException;
use SensitiveParameter;
use KeroGuard\Protocol;

/**
 * Standard PASETO v4.local (XChaCha20 + BLAKE2b-256 + PAE + implicit assertion)
 * built directly over PHP 8.6 libsodium per PROTOCOL_V1 §4.3.
 */
final class PasetoV4
{
    private const string HEADER_LOCAL = 'v4.local.';
    private const string HEADER_PUBLIC = 'v4.public.';
    private const int NONCE_BYTES = 32;
    private const int TAG_BYTES = 32;
    private const int ED25519_SIG_BYTES = 64;

    /**
     * @param array<string, mixed> $claims
     */
    public static function encryptLocal(
        array $claims,
        #[SensitiveParameter]
        string $tenantKey,
        string $kid,
        string $siteId,
        string $originHash,
        ?string $nonceOverride = null,
    ): string {
        if (strlen($tenantKey) !== 32) {
            throw new InvalidArgumentException('PASETO v4.local key must be 32 bytes.');
        }

        $nonce = $nonceOverride ?? random_bytes(self::NONCE_BYTES);
        if (strlen($nonce) !== self::NONCE_BYTES) {
            throw new InvalidArgumentException('PASETO v4.local nonce must be 32 bytes.');
        }

        $plaintext = json_encode($claims, JSON_THROW_ON_ERROR);
        $footer = json_encode(['kid' => $kid, 'v' => Protocol::VERSION], JSON_THROW_ON_ERROR);
        $implicit = self::implicitAssertion($siteId, $originHash);

        $tmp = sodium_crypto_generichash('paseto-encryption-key' . $nonce, $tenantKey, 56);
        $ek = substr($tmp, 0, 32);
        $n2 = substr($tmp, 32, 24);
        $ak = sodium_crypto_generichash('paseto-auth-key-for-aead' . $nonce, $tenantKey, 32);

        $ciphertext = sodium_crypto_stream_xchacha20_xor($plaintext, $n2, $ek);
        $preAuth = self::pae([self::HEADER_LOCAL, $nonce, $ciphertext, $footer, $implicit]);
        $tag = sodium_crypto_generichash($preAuth, $ak, self::TAG_BYTES);

        return self::HEADER_LOCAL
            . Base64Url::encode($nonce . $ciphertext . $tag)
            . '.'
            . Base64Url::encode($footer);
    }

    /**
     * @param callable(string): ?string $keyResolver Receives `kid`, returns 32-byte tenant key or null
     * @return array<string, mixed>|null Returns decoded claims or null if invalid/tampered
     */
    public static function decryptLocal(
        string $token,
        callable $keyResolver,
        string $siteId,
        string $originHash,
    ): ?array {
        if (!str_starts_with($token, self::HEADER_LOCAL)) {
            return null;
        }

        $parts = explode('.', $token);
        if (count($parts) !== 4 || $parts[0] !== 'v4' || $parts[1] !== 'local') {
            return null;
        }

        try {
            $body = Base64Url::decode($parts[2]);
            $footer = Base64Url::decode($parts[3]);
            $footerData = json_decode($footer, true, 8, JSON_THROW_ON_ERROR);
        } catch (InvalidArgumentException|JsonException) {
            return null;
        }

        if (!is_array($footerData) || !is_string($footerData['kid'] ?? null) || ($footerData['v'] ?? null) !== Protocol::VERSION) {
            return null;
        }

        $kid = $footerData['kid'];
        $tenantKey = $keyResolver($kid);
        if (!is_string($tenantKey) || strlen($tenantKey) !== 32) {
            return null;
        }

        if (strlen($body) < self::NONCE_BYTES + self::TAG_BYTES + 2) {
            return null;
        }

        $nonce = substr($body, 0, self::NONCE_BYTES);
        $ciphertext = substr($body, self::NONCE_BYTES, -self::TAG_BYTES);
        $tag = substr($body, -self::TAG_BYTES);

        $implicit = self::implicitAssertion($siteId, $originHash);
        $ak = sodium_crypto_generichash('paseto-auth-key-for-aead' . $nonce, $tenantKey, 32);
        $preAuth = self::pae([self::HEADER_LOCAL, $nonce, $ciphertext, $footer, $implicit]);
        $expectedTag = sodium_crypto_generichash($preAuth, $ak, self::TAG_BYTES);

        if (!hash_equals($expectedTag, $tag)) {
            return null;
        }

        $tmp = sodium_crypto_generichash('paseto-encryption-key' . $nonce, $tenantKey, 56);
        $ek = substr($tmp, 0, 32);
        $n2 = substr($tmp, 32, 24);
        $plaintext = sodium_crypto_stream_xchacha20_xor($ciphertext, $n2, $ek);

        try {
            $decoded = json_decode($plaintext, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (!is_array($decoded)) {
            return null;
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * Signs a PASETO `v4.public` (Ed25519) token per PROTOCOL_V1 §4.3.
     *
     * @param array<string, mixed> $claims
     */
    public static function signPublic(
        array $claims,
        #[SensitiveParameter]
        string $ed25519SecretKey,
        string $kid,
        string $siteId,
        string $originHash,
    ): string {
        if (strlen($ed25519SecretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidArgumentException('Ed25519 secret key must be 64 bytes.');
        }

        $message = json_encode($claims, JSON_THROW_ON_ERROR);
        $footer = json_encode(['kid' => $kid, 'v' => Protocol::VERSION], JSON_THROW_ON_ERROR);
        $implicit = self::implicitAssertion($siteId, $originHash);

        $m2 = self::pae([self::HEADER_PUBLIC, $message, $footer, $implicit]);
        $signature = sodium_crypto_sign_detached($m2, $ed25519SecretKey);

        return self::HEADER_PUBLIC
            . Base64Url::encode($message . $signature)
            . '.'
            . Base64Url::encode($footer);
    }

    /**
     * Verifies a PASETO `v4.public` (Ed25519) token using `kid`-indexed public keys.
     *
     * @param callable(string): ?string $publicKeyResolver Receives `kid`, returns 32-byte Ed25519 public key or null
     * @return array<string, mixed>|null
     */
    public static function verifyPublic(
        string $token,
        callable $publicKeyResolver,
        string $siteId,
        string $originHash,
    ): ?array {
        if (!str_starts_with($token, self::HEADER_PUBLIC)) {
            return null;
        }

        $parts = explode('.', $token);
        if (count($parts) !== 4 || $parts[0] !== 'v4' || $parts[1] !== 'public') {
            return null;
        }

        try {
            $body = Base64Url::decode($parts[2]);
            $footer = Base64Url::decode($parts[3]);
            $footerData = json_decode($footer, true, 8, JSON_THROW_ON_ERROR);
        } catch (InvalidArgumentException|JsonException) {
            return null;
        }

        if (!is_array($footerData) || !is_string($footerData['kid'] ?? null) || ($footerData['v'] ?? null) !== Protocol::VERSION) {
            return null;
        }

        $kid = $footerData['kid'];
        $publicKey = $publicKeyResolver($kid);
        if (!is_string($publicKey) || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return null;
        }

        if (strlen($body) < self::ED25519_SIG_BYTES + 2) {
            return null;
        }

        $message = substr($body, 0, -self::ED25519_SIG_BYTES);
        $signature = substr($body, -self::ED25519_SIG_BYTES);
        $implicit = self::implicitAssertion($siteId, $originHash);
        $m2 = self::pae([self::HEADER_PUBLIC, $message, $footer, $implicit]);

        if (!sodium_crypto_sign_verify_detached($signature, $m2, $publicKey)) {
            return null;
        }

        try {
            $decoded = json_decode($message, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (!is_array($decoded)) {
            return null;
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    public static function implicitAssertion(string $siteId, string $originHash): string
    {
        return 'kg:paseto:v1|' . $siteId . '|' . $originHash;
    }

    /**
     * Pre-Authentication Encoding (PAE) per PASETO v4 specification.
     *
     * @param list<string> $pieces
     */
    public static function pae(array $pieces): string
    {
        $out = pack('P', count($pieces));
        foreach ($pieces as $piece) {
            $out .= pack('P', strlen($piece)) . $piece;
        }
        return $out;
    }
}
