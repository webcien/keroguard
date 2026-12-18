<?php

declare(strict_types=1);

namespace KeroGuard\Client\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Client\LocalPasetoVerifier;
use KeroGuard\Client\Verdict;

final class LocalPasetoVerifierTest extends TestCase
{
    public function testVerifiesSharedPasetoV4PublicVectorOfflineAndPreventsReplay(): void
    {
        $path = dirname(__DIR__, 4) . '/tests/vectors/paseto_v4_and_mac.json';
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        $doc = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($doc);

        $keys = $doc['keys'] ?? null;
        $pub = $doc['paseto_v4_public'] ?? null;
        self::assertIsArray($keys);
        self::assertIsArray($pub);

        $jwks = $pub['jwks'] ?? null;
        $claims = $pub['claims'] ?? null;
        $token = $pub['expected_token'] ?? null;
        $siteId = $keys['site_id'] ?? null;
        $origin = $keys['origin'] ?? null;

        self::assertIsArray($jwks);
        self::assertIsArray($claims);
        self::assertIsString($token);
        self::assertIsString($siteId);
        self::assertIsString($origin);

        /** @var array{keys?: list<array<string, mixed>>} $jwksTyped */
        $jwksTyped = $jwks;
        $formHash = is_string($claims['form_hash'] ?? null) ? $claims['form_hash'] : null;
        $schemaHash = is_string($claims['form_schema_hash'] ?? null) ? $claims['form_schema_hash'] : null;

        /** @var array<string, bool> $spent */
        $spent = [];
        $consumer = static function (string $jti) use (&$spent): bool {
            if (isset($spent[$jti])) {
                return false;
            }
            $spent[$jti] = true;
            return true;
        };

        $verifier = new LocalPasetoVerifier($jwksTyped, $consumer);
        $now = 1_797_458_010;

        // Wrong origin MUST fail implicit assertion
        $badOrigin = $verifier->verify($token, $siteId, 'signup', 'https://evil.example', $formHash, $schemaHash, $now);
        self::assertFalse($badOrigin->valid);

        // Wrong form_hash MUST fail
        $badForm = $verifier->verify($token, $siteId, 'signup', $origin, 'wrong_hash', $schemaHash, $now);
        self::assertFalse($badForm->valid);
        self::assertSame('form_hash_mismatch', $badForm->error);

        // Valid offline Ed25519 verification succeeds
        $ok = $verifier->verify($token, $siteId, 'signup', $origin, $formHash, $schemaHash, $now);
        self::assertTrue($ok->valid);
        self::assertTrue($ok->shouldAllow());
        self::assertSame(Verdict::Allow, $ok->verdict);
        self::assertSame('HUMAN', $ok->classification);

        // Replaying the same jti locally MUST fail as token_spent
        $replay = $verifier->verify($token, $siteId, 'signup', $origin, $formHash, $schemaHash, $now);
        self::assertFalse($replay->valid);
        self::assertSame('token_spent', $replay->error);
    }
}
