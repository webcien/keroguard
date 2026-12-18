<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Config\SiteConfig;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\ChallengeMac;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PasetoV4;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Crypto\WebBotAuthVerifier;
use KeroGuard\Http\ChallengeHandler;
use KeroGuard\Http\PublicKeyHandler;
use KeroGuard\Http\SiteVerifyHandler;
use KeroGuard\Http\VerifyHandler;
use KeroGuard\Storage\RateLimitCache;
use KeroGuard\Storage\SqliteTenantRegistryStore;
use KeroGuard\Storage\SqliteTenantStore;

final class MultiTenantHubTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_hub_' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testPasetoV4PublicJwksAndKidRotation(): void
    {
        $ring = new KeyRing('2026-12', [
            '2026-11' => random_bytes(32),
            '2026-12' => random_bytes(32),
        ]);

        $pkHandler = new PublicKeyHandler($ring);
        $res1 = $pkHandler->handle();
        self::assertSame(200, $res1->statusCode);
        self::assertSame('public, max-age=300', $res1->headers['Cache-Control'] ?? null);
        $etag = $res1->headers['ETag'] ?? '';
        self::assertNotSame('', $etag);
        self::assertIsArray($res1->body);
        $keys = $res1->body['keys'] ?? null;
        self::assertIsArray($keys);
        self::assertCount(2, $keys);

        // Conditional GET returns 304 Not Modified
        $res304 = $pkHandler->handle($etag);
        self::assertSame(304, $res304->statusCode);
        self::assertNull($res304->body);

        // Token signed with previous kid '2026-11' still verifies during rotation
        $kpOld = $ring->deriveEd25519Keypair('2026-11');
        $oh = ChallengeMac::originHash('https://sitea.example');
        $claims = ['v' => 1, 'jti' => 'j1', 'site_id' => 'kg_a', 'action' => 'login', 'verdict' => 'allow'];
        $token = PasetoV4::signPublic($claims, $kpOld['secretKey'], '2026-11', 'kg_a', $oh);

        $resolver = static fn (string $k): ?string => $ring->hasKid($k) ? $ring->deriveEd25519Keypair($k)['publicKey'] : null;
        self::assertSame($claims, PasetoV4::verifyPublic($token, $resolver, 'kg_a', $oh));
        self::assertNull(PasetoV4::verifyPublic($token, $resolver, 'kg_b', $oh));
    }

    public function testCgnatRateLimitRaisesPowWithoutBlockingAndRespectsOptInCollective(): void
    {
        $ring = new KeyRing('2026-12', ['2026-12' => random_bytes(32)]);
        $rl = new RateLimitCache($this->tmpDir, $ring, allowApcu: false);

        // Verify IPv4 /32+/24 and IPv6 /64+/56+/48 extraction
        $v4 = RateLimitCache::extractPrefixes('189.203.44.17');
        self::assertArrayHasKey('v4_32', $v4);
        self::assertArrayHasKey('v4_24', $v4);

        $v6 = RateLimitCache::extractPrefixes('2806:107e:1a2b:3c4d:5e6f:7080:90a0:b0c0');
        self::assertArrayHasKey('v6_64', $v6);
        self::assertArrayHasKey('v6_56', $v6);
        self::assertArrayHasKey('v6_48', $v6);

        $now = 1_800_000_000;
        // Opt-out tenant MUST NOT create collective_rate.sqlite
        $lastBoost = 0;
        for ($i = 0; $i < 16; $i++) {
            $lastBoost = $rl->recordAndDifficultyBoost('kg_optout', '189.203.44.17', optInCollective: false, now: $now);
        }
        self::assertGreaterThanOrEqual(2, $lastBoost);
        self::assertLessThanOrEqual(6, $lastBoost);
        self::assertFileDoesNotExist($this->tmpDir . DIRECTORY_SEPARATOR . 'collective_rate.sqlite');

        // Opt-in tenant creates collective_rate.sqlite
        $rl->recordAndDifficultyBoost('kg_optin', '189.203.44.17', optInCollective: true, now: $now);
        self::assertFileExists($this->tmpDir . DIRECTORY_SEPARATOR . 'collective_rate.sqlite');
    }

    public function testSqliteTenantRegistryRoundtripAndIsolation(): void
    {
        $regStore = new SqliteTenantRegistryStore($this->tmpDir);
        $siteA = new SiteConfig(
            siteId: 'kg_alpha',
            allowedOrigins: ['https://alpha.example'],
            secretHash: SiteConfig::hashSecret('sec_alpha'),
            monitorMode: false,
            optInCollective: true,
            defaultPowDifficulty: 11,
            actionPolicies: [
                'search' => new ActionPolicy(action: 'search', monitorMode: false, signedAgentPolicy: 'allow'),
            ],
            usePublicTokens: true,
        );
        $regStore->upsert($siteA);

        $loaded = $regStore->loadRegistry();
        $found = $loaded->findBySiteId('kg_alpha');
        self::assertNotNull($found);
        self::assertTrue($found->optInCollective);
        self::assertTrue($found->usePublicTokens);
        self::assertSame(11, $found->defaultPowDifficulty);
        self::assertSame('allow', $found->policyFor('search')->signedAgentPolicy);
        self::assertTrue($found->verifySecret('sec_alpha'));
    }

    public function testWebBotAuthEd25519AppliesActionPolicyAndRejectsTampering(): void
    {
        $kp = sodium_crypto_sign_keypair();
        $agentSk = sodium_crypto_sign_secretkey($kp);
        $agentPk = sodium_crypto_sign_publickey($kp);

        $wba = new WebBotAuthVerifier([
            'crawler-k1' => ['agentId' => 'trusted-search-agent', 'publicKey' => $agentPk],
        ]);

        $t0 = 1_800_000_000;
        $baseHeaders = ['signature-agent' => '"https://crawler.example"'];
        $signed = WebBotAuthVerifier::signHeaders(
            $agentSk,
            'crawler-k1',
            'keroguard.test:8080',
            ['@authority', 'signature-agent'],
            $baseHeaders,
            $t0,
            $t0 + 300,
        );
        $reqHeaders = array_merge($baseHeaders, $signed);

        self::assertSame('trusted-search-agent', $wba->verify($reqHeaders, 'keroguard.test:8080', $t0 + 10));
        // Wrong authority or expired signature MUST fail
        self::assertNull($wba->verify($reqHeaders, 'evil.example', $t0 + 10));
        self::assertNull($wba->verify($reqHeaders, 'keroguard.test:8080', $t0 + 500));

        // End-to-end inside VerifyHandler -> SiteVerifyHandler with per-action policy ('allow' on search)
        $secret = 'wba_site_secret';
        $site = new SiteConfig(
            siteId: 'kg_wba',
            allowedOrigins: ['https://wba.example'],
            secretHash: SiteConfig::hashSecret($secret),
            monitorMode: false,
            defaultPowDifficulty: 8,
            actionPolicies: [
                'search' => new ActionPolicy(action: 'search', monitorMode: false, signedAgentPolicy: 'allow'),
            ],
        );

        $registry = new TenantRegistry([$site]);
        $ring = new KeyRing('2026-12', ['2026-12' => random_bytes(32)]);
        $store = new SqliteTenantStore($this->tmpDir);
        $pow = new PowVerifier();

        $chRes = (new ChallengeHandler($registry, $ring))->handle(
            '{"v":1,"siteId":"kg_wba","action":"search"}',
            'https://wba.example',
            $t0,
        );
        $ch = $chRes->body;
        self::assertIsArray($ch);
        $salt = is_string($ch['salt'] ?? null) ? $ch['salt'] : '';
        $cid = is_string($ch['cid'] ?? null) ? $ch['cid'] : '';
        $k = is_int($ch['k'] ?? null) ? $ch['k'] : 16;
        $d = is_int($ch['d'] ?? null) ? $ch['d'] : 8;

        $saltBin = (string) hex2bin($salt);
        $sols = [];
        for ($i = 0; $i < $k; $i++) {
            $n = 0;
            while (true) {
                $h = sodium_crypto_generichash($saltBin . $cid . pack('v', $i) . pack('P', $n), '', 32);
                if (PowVerifier::hasLeadingZeroBits($h, $d)) {
                    $sols[] = $n;
                    break;
                }
                $n++;
            }
        }

        $vHandler = new VerifyHandler($registry, $ring, $pow, $store, webBotAuth: $wba);
        $vRes = $vHandler->handle(
            json_encode(array_merge($ch, ['siteId' => 'kg_wba', 'action' => 'search', 'solutions' => $sols]), JSON_THROW_ON_ERROR),
            'https://wba.example',
            $t0 + 2,
            $reqHeaders,
            'keroguard.test:8080',
        );
        self::assertSame(200, $vRes->statusCode);
        self::assertIsArray($vRes->body);
        $token = is_string($vRes->body['token'] ?? null) ? $vRes->body['token'] : '';

        $svRes = (new SiteVerifyHandler($registry, $ring, $store))->handle(
            json_encode(['v' => 1, 'token' => $token, 'expectedAction' => 'search', 'expectedOrigin' => 'https://wba.example'], JSON_THROW_ON_ERROR),
            'Bearer ' . $secret,
            $t0 + 3,
        );
        self::assertIsArray($svRes->body);
        self::assertTrue($svRes->body['valid'] ?? false);
        self::assertSame('allow', $svRes->body['verdict'] ?? null);
        self::assertSame('SIGNED_AGENT', $svRes->body['class'] ?? null);
    }
}
