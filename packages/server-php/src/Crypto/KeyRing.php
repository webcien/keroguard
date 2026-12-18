<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;

/**
 * Multi-tenant key hierarchy per PROTOCOL_V1 §2.
 *
 * Master keys MUST live outside the webroot (`chmod 0600`) and NEVER in SQLite.
 * Per-tenant keys are derived via `sodium_crypto_kdf_derive_from_key()` + keyed BLAKE2b domain separation.
 */
final readonly class KeyRing
{
    private const int SUBKEY_CHALLENGE_MAC = 1;
    private const string CTX_CHALLENGE_MAC = 'KGCHMAC1';

    private const int SUBKEY_PASETO_LOCAL = 2;
    private const string CTX_PASETO_LOCAL = 'KGPASET1';

    private const int SUBKEY_RATE_SALT = 3;
    private const string CTX_RATE_SALT = 'KGRATEP1';

    private const int SUBKEY_SIGN_ED25519 = 4;
    private const string CTX_SIGN_ED25519 = 'KGSIGED1';

    /**
     * @param non-empty-array<string, string> $masterKeys Map of kid => 32-byte raw master key
     */
    public function __construct(
        private string $activeKid,
        #[SensitiveParameter]
        private array $masterKeys,
    ) {
        if (!isset($this->masterKeys[$this->activeKid])) {
            throw new InvalidArgumentException('Active kid must exist in masterKeys.');
        }
        foreach ($this->masterKeys as $kid => $key) {
            if ($kid === '' || strlen($key) !== SODIUM_CRYPTO_KDF_KEYBYTES) {
                throw new InvalidArgumentException('Every master key must be exactly 32 bytes with a non-empty kid.');
            }
        }
    }

    public static function fromKeyFile(string $path, string $activeKid = '2026-12'): self
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new RuntimeException('Master key file is missing or unreadable.');
        }
        $raw = trim((string) file_get_contents($path));
        $binary = strlen($raw) === 64 && ctype_xdigit($raw)
            ? (string) hex2bin($raw)
            : Base64Url::decode($raw);

        return new self($activeKid, [$activeKid => $binary]);
    }

    public function activeKid(): string
    {
        return $this->activeKid;
    }

    public function hasKid(string $kid): bool
    {
        return isset($this->masterKeys[$kid]);
    }

    public function deriveChallengeMacKey(string $siteId, ?string $kid = null): string
    {
        return $this->deriveTenantKey($siteId, self::SUBKEY_CHALLENGE_MAC, self::CTX_CHALLENGE_MAC, $kid);
    }

    public function derivePasetoLocalKey(string $siteId, ?string $kid = null): string
    {
        return $this->deriveTenantKey($siteId, self::SUBKEY_PASETO_LOCAL, self::CTX_PASETO_LOCAL, $kid);
    }

    public function deriveDailyRateSalt(string $utcDateYmd, ?string $kid = null): string
    {
        $purposeKey = $this->derivePurposeKey(self::SUBKEY_RATE_SALT, self::CTX_RATE_SALT, $kid);
        return sodium_crypto_generichash('kg:rate:v1:' . $utcDateYmd, $purposeKey, 32);
    }

    /**
     * Derives the deterministic Ed25519 signing keypair for `kid` per PROTOCOL_V1 §2.
     *
     * @return array{secretKey: string, publicKey: string}
     */
    public function deriveEd25519Keypair(?string $kid = null): array
    {
        $seed = $this->derivePurposeKey(self::SUBKEY_SIGN_ED25519, self::CTX_SIGN_ED25519, $kid);
        if ($seed === '') {
            throw new RuntimeException('Derived Ed25519 seed cannot be empty.');
        }
        $keypair = sodium_crypto_sign_seed_keypair($seed);
        return [
            'secretKey' => sodium_crypto_sign_secretkey($keypair),
            'publicKey' => sodium_crypto_sign_publickey($keypair),
        ];
    }

    /**
     * Exports all active/rotatable Ed25519 public keys in JWKS format (`OKP` / `Ed25519`).
     *
     * @return array{keys: list<array{kid: string, kty: string, crv: string, use: string, alg: string, x: string}>}
     */
    public function publicKeysJwks(): array
    {
        $keys = [];
        foreach (array_keys($this->masterKeys) as $kid) {
            $kp = $this->deriveEd25519Keypair($kid);
            $keys[] = [
                'kid' => $kid,
                'kty' => 'OKP',
                'crv' => 'Ed25519',
                'use' => 'sig',
                'alg' => 'EdDSA',
                'x' => Base64Url::encode($kp['publicKey']),
            ];
        }
        return ['keys' => $keys];
    }

    private function deriveTenantKey(string $siteId, int $subkeyId, string $context, ?string $kid): string
    {
        $purposeKey = $this->derivePurposeKey($subkeyId, $context, $kid);
        return sodium_crypto_generichash('kg:tenant:v1:' . $siteId, $purposeKey, 32);
    }

    private function derivePurposeKey(int $subkeyId, string $context, ?string $kid): string
    {
        $resolvedKid = $kid ?? $this->activeKid;
        if (!isset($this->masterKeys[$resolvedKid])) {
            throw new InvalidArgumentException('Unknown key id.');
        }
        return sodium_crypto_kdf_derive_from_key(32, $subkeyId, $context, $this->masterKeys[$resolvedKid]);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'activeKid' => $this->activeKid,
            'availableKids' => array_keys($this->masterKeys),
            'masterKeys' => '[REDACTED]',
        ];
    }
}
