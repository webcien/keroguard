<?php

declare(strict_types=1);

namespace KeroGuard\Config;

use SensitiveParameter;
use KeroGuard\Crypto\PowVerifier;

final readonly class SiteConfig
{
    /**
     * @param non-empty-list<string> $allowedOrigins
     * @param array<string, ActionPolicy> $actionPolicies
     */
    public function __construct(
        public string $siteId,
        public array $allowedOrigins,
        #[SensitiveParameter]
        public string $secretHash = '',
        public bool $monitorMode = true,
        public bool $optInCollective = false,
        public string $defaultPowProfile = PowVerifier::PROFILE_BLAKE2B_K16,
        public int $defaultPowDifficulty = 10,
        public int $defaultArgon2MemoryKib = 1024,
        public array $actionPolicies = [],
        public bool $usePublicTokens = false,
    ) {}

    public static function hashSecret(#[SensitiveParameter] string $plainSecret): string
    {
        return bin2hex(sodium_crypto_generichash('kg:secret:v1:' . $plainSecret, '', 32));
    }

    public function verifySecret(#[SensitiveParameter] string $providedSecret): bool
    {
        if ($this->secretHash === '' || $providedSecret === '') {
            return false;
        }
        return hash_equals($this->secretHash, self::hashSecret($providedSecret));
    }

    public function policyFor(string $action): ActionPolicy
    {
        return $this->actionPolicies[$action] ?? new ActionPolicy(
            action: $action,
            monitorMode: $this->monitorMode,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'siteId' => $this->siteId,
            'allowedOrigins' => $this->allowedOrigins,
            'secretHash' => '[REDACTED]',
            'monitorMode' => $this->monitorMode,
            'optInCollective' => $this->optInCollective,
            'defaultPowProfile' => $this->defaultPowProfile,
            'defaultPowDifficulty' => $this->defaultPowDifficulty,
        ];
    }
}
