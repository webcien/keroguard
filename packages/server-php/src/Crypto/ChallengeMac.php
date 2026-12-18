<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use SensitiveParameter;

/**
 * Keyed BLAKE2b-256 Challenge MAC per PROTOCOL_V1 §3.2.
 * Never uses unkeyed hashes as MACs.
 */
final class ChallengeMac
{
    public static function originHash(string $normalizedOrigin): string
    {
        return Base64Url::encode(sodium_crypto_generichash($normalizedOrigin, '', 16));
    }

    public static function canonicalString(
        string $kid,
        string $siteId,
        string $originHash,
        string $action,
        string $cid,
        string $salt,
        string $profile,
        int $k,
        int $d,
        int $m,
        int $t,
        int $iat,
        int $exp,
    ): string {
        return sprintf(
            'kg:ch:v1|%s|%s|%s|%s|%s|%s|%s|%d|%d|%d|%d|%d|%d',
            $kid,
            $siteId,
            $originHash,
            $action,
            $cid,
            $salt,
            $profile,
            $k,
            $d,
            $m,
            $t,
            $iat,
            $exp,
        );
    }

    public static function compute(
        #[SensitiveParameter]
        string $tenantChallengeKey,
        string $kid,
        string $siteId,
        string $originHash,
        string $action,
        string $cid,
        string $salt,
        string $profile,
        int $k,
        int $d,
        int $m,
        int $t,
        int $iat,
        int $exp,
    ): string {
        $canonical = self::canonicalString(
            $kid,
            $siteId,
            $originHash,
            $action,
            $cid,
            $salt,
            $profile,
            $k,
            $d,
            $m,
            $t,
            $iat,
            $exp,
        );

        return Base64Url::encode(sodium_crypto_generichash($canonical, $tenantChallengeKey, 32));
    }

    public static function verify(
        #[SensitiveParameter]
        string $tenantChallengeKey,
        string $expectedMac,
        string $kid,
        string $siteId,
        string $originHash,
        string $action,
        string $cid,
        string $salt,
        string $profile,
        int $k,
        int $d,
        int $m,
        int $t,
        int $iat,
        int $exp,
    ): bool {
        if ($expectedMac === '') {
            return false;
        }
        $actual = self::compute(
            $tenantChallengeKey,
            $kid,
            $siteId,
            $originHash,
            $action,
            $cid,
            $salt,
            $profile,
            $k,
            $d,
            $m,
            $t,
            $iat,
            $exp,
        );
        return hash_equals($actual, $expectedMac);
    }
}
