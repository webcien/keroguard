<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Crypto\ChallengeMac;
use KeroGuard\Crypto\FormHash;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PasetoV4;
use KeroGuard\Crypto\PowVerifier;

final class CrossLangVectorsTest extends TestCase
{
    /**
     * @return array<string, mixed>
     */
    private static function loadJson(string $file): array
    {
        $path = dirname(__DIR__, 3) . '/tests/vectors/' . $file;
        $raw = file_get_contents($path);
        self::assertIsString($raw, 'Missing vector file: ' . $file);
        $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @param array<mixed, mixed> $arr
     */
    private static function str(array $arr, string $key): string
    {
        $v = $arr[$key] ?? null;
        self::assertIsString($v, "Expected string for key {$key}");
        return $v;
    }

    /**
     * @param array<mixed, mixed> $arr
     */
    private static function intVal(array $arr, string $key): int
    {
        $v = $arr[$key] ?? null;
        self::assertIsInt($v, "Expected int for key {$key}");
        return $v;
    }

    /**
     * @param array<mixed, mixed> $arr
     */
    private static function boolVal(array $arr, string $key): bool
    {
        $v = $arr[$key] ?? null;
        self::assertIsBool($v, "Expected bool for key {$key}");
        return $v;
    }

    public function testVerifiesAll30Blake2bK16Vectors(): void
    {
        $doc = self::loadJson('pow_blake2b_k16.json');
        $vectors = $doc['vectors'] ?? null;
        self::assertIsArray($vectors);
        self::assertCount(30, $vectors);

        $verifier = new PowVerifier();
        foreach ($vectors as $v) {
            self::assertIsArray($v);
            $solsRaw = $v['solutions'] ?? null;
            self::assertIsArray($solsRaw);
            $solutions = [];
            foreach ($solsRaw as $item) {
                self::assertIsInt($item);
                $solutions[] = $item;
            }
            $actual = $verifier->verifyBlake2bK16(
                self::str($v, 'salt'),
                self::str($v, 'cid'),
                self::intVal($v, 'k'),
                self::intVal($v, 'd'),
                $solutions,
            );
            self::assertSame(self::boolVal($v, 'expected_valid'), $actual, 'Mismatch on vector ' . self::str($v, 'id'));
        }
    }

    public function testVerifiesAll13Argon2idLiteVectors(): void
    {
        $doc = self::loadJson('pow_argon2id_lite.json');
        $vectors = $doc['vectors'] ?? null;
        self::assertIsArray($vectors);
        self::assertCount(13, $vectors);

        $verifier = new PowVerifier();
        foreach ($vectors as $v) {
            self::assertIsArray($v);
            $actual = $verifier->verifyArgon2idLite(
                self::str($v, 'salt'),
                self::str($v, 'cid'),
                self::intVal($v, 'm_kib'),
                self::intVal($v, 't'),
                self::intVal($v, 'd'),
                [self::intVal($v, 'nonce')],
            );
            self::assertSame(self::boolVal($v, 'expected_valid'), $actual, 'Mismatch on vector ' . self::str($v, 'id'));
        }
    }

    public function testVerifiesKdfChallengeMacPasetoV4AndFormHashVectors(): void
    {
        $doc = self::loadJson('paseto_v4_and_mac.json');
        $keys = $doc['keys'] ?? null;
        self::assertIsArray($keys);

        $kid = self::str($keys, 'kid');
        $siteId = self::str($keys, 'site_id');
        $origin = self::str($keys, 'origin');
        $masterKey = hex2bin(self::str($keys, 'master_key_hex'));
        self::assertIsString($masterKey);

        $ring = new KeyRing($kid, [$kid => $masterKey]);
        self::assertSame('[REDACTED]', $ring->__debugInfo()['masterKeys']);

        $macKey = $ring->deriveChallengeMacKey($siteId, $kid);
        $pasetoKey = $ring->derivePasetoLocalKey($siteId, $kid);
        self::assertSame(self::str($keys, 'tenant_challenge_key_hex'), bin2hex($macKey));
        self::assertSame(self::str($keys, 'tenant_paseto_local_key_hex'), bin2hex($pasetoKey));

        // Key isolation: different tenant MUST derive a distinct key
        self::assertNotSame($pasetoKey, $ring->derivePasetoLocalKey('kg_site_other', $kid));

        $originHash = ChallengeMac::originHash($origin);
        self::assertSame(self::str($keys, 'origin_hash'), $originHash);

        // Challenge MAC positive & negative
        $ch = $doc['challenge_mac'] ?? null;
        self::assertIsArray($ch);
        $expectedMac = self::str($ch, 'expected_mac');

        self::assertTrue(ChallengeMac::verify(
            $macKey,
            $expectedMac,
            $kid,
            $siteId,
            $originHash,
            self::str($ch, 'action'),
            self::str($ch, 'cid'),
            self::str($ch, 'salt'),
            self::str($ch, 'profile'),
            self::intVal($ch, 'k'),
            self::intVal($ch, 'd'),
            self::intVal($ch, 'm'),
            self::intVal($ch, 't'),
            self::intVal($ch, 'iat'),
            self::intVal($ch, 'exp'),
        ));

        // 1-char tampered MAC MUST fail
        $tamperedMac = ($expectedMac[0] === 'A' ? 'B' : 'A') . substr($expectedMac, 1);
        self::assertFalse(ChallengeMac::verify(
            $macKey,
            $tamperedMac,
            $kid,
            $siteId,
            $originHash,
            self::str($ch, 'action'),
            self::str($ch, 'cid'),
            self::str($ch, 'salt'),
            self::str($ch, 'profile'),
            self::intVal($ch, 'k'),
            self::intVal($ch, 'd'),
            self::intVal($ch, 'm'),
            self::intVal($ch, 't'),
            self::intVal($ch, 'iat'),
            self::intVal($ch, 'exp'),
        ));

        // PASETO v4.local deterministic encryption, decryption, and tampering rejection
        $p4 = $doc['paseto_v4_local'] ?? null;
        self::assertIsArray($p4);
        $claimsRaw = $p4['claims'] ?? null;
        self::assertIsArray($claimsRaw);
        /** @var array<string, mixed> $claims */
        $claims = $claimsRaw;
        $nonce = hex2bin(self::str($p4, 'nonce_hex'));
        self::assertIsString($nonce);
        $expectedToken = self::str($p4, 'expected_token');

        $token = PasetoV4::encryptLocal($claims, $pasetoKey, $kid, $siteId, $originHash, $nonce);
        self::assertSame($expectedToken, $token);

        $resolver = static fn (string $k): ?string => $k === $kid ? $pasetoKey : null;
        $decrypted = PasetoV4::decryptLocal($token, $resolver, $siteId, $originHash);
        self::assertSame($claims, $decrypted);

        // Wrong site_id or origin_hash MUST fail implicit assertion
        self::assertNull(PasetoV4::decryptLocal($token, $resolver, 'kg_other_site', $originHash));
        self::assertNull(PasetoV4::decryptLocal($token, $resolver, $siteId, 'wrong_origin_hash'));

        // Tampered token payload MUST fail authentication tag
        $parts = explode('.', $token);
        $parts[2] = ($parts[2][0] === 'A' ? 'B' : 'A') . substr($parts[2], 1);
        self::assertNull(PasetoV4::decryptLocal(implode('.', $parts), $resolver, $siteId, $originHash));

        // Canonical form_schema_hash and form_hash vectors
        $fhVectors = $doc['form_hash_vectors'] ?? null;
        self::assertIsArray($fhVectors);
        foreach ($fhVectors as $fh) {
            self::assertIsArray($fh);
            $namesRaw = $fh['field_names'] ?? null;
            $fieldsRaw = $fh['fields'] ?? null;
            self::assertIsArray($namesRaw);
            self::assertIsArray($fieldsRaw);

            $fieldNames = [];
            foreach ($namesRaw as $n) {
                self::assertIsString($n);
                $fieldNames[] = $n;
            }
            $fields = [];
            foreach ($fieldsRaw as $fk => $fv) {
                self::assertIsString($fk);
                self::assertIsString($fv);
                $fields[$fk] = $fv;
            }

            $action = self::str($fh, 'action');
            self::assertSame(
                self::str($fh, 'expected_schema_hash'),
                FormHash::computeSchemaHash($action, $fieldNames),
            );
            self::assertSame(
                self::str($fh, 'expected_form_hash'),
                FormHash::computeFormHash($action, $fields),
            );
        }
    }
}
