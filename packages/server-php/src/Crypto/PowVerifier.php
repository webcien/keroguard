<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use SodiumException;

/**
 * Server-side PoW verifier for `blake2b_k16` (< 0.2 ms) and `argon2id_lite` (1-5 ms).
 * Bit-for-bit parity with `packages/core-wasm` per PROTOCOL_V1 §4.1 and §4.2.
 */
final class PowVerifier
{
    public const string PROFILE_BLAKE2B_K16 = 'blake2b_k16';
    public const string PROFILE_ARGON2ID_LITE = 'argon2id_lite';

    /**
     * @param list<int> $solutions
     */
    public function verify(
        string $profile,
        string $saltHex,
        string $cid,
        int $k,
        int $d,
        int $m,
        int $t,
        array $solutions,
    ): bool {
        return match ($profile) {
            self::PROFILE_BLAKE2B_K16 => $this->verifyBlake2bK16($saltHex, $cid, $k, $d, $solutions),
            self::PROFILE_ARGON2ID_LITE => $this->verifyArgon2idLite($saltHex, $cid, $m, $t, $d, $solutions),
            default => false,
        };
    }

    /**
     * @param list<int> $solutions
     */
    public function verifyBlake2bK16(
        string $saltHex,
        string $cid,
        int $k,
        int $d,
        array $solutions,
    ): bool {
        $salt = self::decodeSalt($saltHex);
        if ($salt === null || $cid === '' || $k < 1 || $k > 64 || $d < 1 || $d > 32) {
            return false;
        }
        if (count($solutions) !== $k) {
            return false;
        }

        $prefix = $salt . $cid;
        for ($i = 0; $i < $k; $i++) {
            $nonce = $solutions[$i];
            if ($nonce < 0) {
                return false;
            }
            $msg = $prefix . pack('v', $i) . pack('P', $nonce);
            $digest = sodium_crypto_generichash($msg, '', 32);
            if (!self::hasLeadingZeroBits($digest, $d)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param list<int> $solutions
     */
    public function verifyArgon2idLite(
        string $saltHex,
        string $cid,
        int $memoryKib,
        int $iterations,
        int $d,
        array $solutions,
    ): bool {
        $salt = self::decodeSalt($saltHex);
        if (
            $salt === null
            || $cid === ''
            || $memoryKib < 1024
            || $memoryKib > 4096
            || ($memoryKib % 4) !== 0
            || $iterations !== 1
            || $d < 1
            || $d > 16
            || count($solutions) !== 1
        ) {
            return false;
        }

        $nonce = $solutions[0];
        if ($nonce < 0) {
            return false;
        }

        $password = $cid . ':' . pack('P', $nonce);
        try {
            $digest = sodium_crypto_pwhash(
                32,
                $password,
                $salt,
                $iterations,
                $memoryKib * 1024,
                SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
            );
        } catch (SodiumException) {
            return false;
        }

        return self::hasLeadingZeroBits($digest, $d);
    }

    public static function hasLeadingZeroBits(string $digest, int $difficultyBits): bool
    {
        if (strlen($digest) !== 32 || $difficultyBits < 0 || $difficultyBits > 255) {
            return false;
        }
        if ($difficultyBits === 0) {
            return true;
        }

        $fullBytes = intdiv($difficultyBits, 8);
        $remBits = $difficultyBits % 8;

        for ($i = 0; $i < $fullBytes; $i++) {
            if (ord($digest[$i]) !== 0) {
                return false;
            }
        }

        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($digest[$fullBytes]) & $mask) !== 0) {
                return false;
            }
        }

        return true;
    }

    private static function decodeSalt(string $saltHex): ?string
    {
        if (strlen($saltHex) !== 32 || !ctype_xdigit($saltHex)) {
            return null;
        }
        $bin = hex2bin($saltHex);
        return $bin !== false && strlen($bin) === 16 ? $bin : null;
    }
}
