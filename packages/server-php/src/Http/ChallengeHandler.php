<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use JsonException;
use Time\Duration;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\Base64Url;
use KeroGuard\Crypto\ChallengeMac;
use KeroGuard\Crypto\ChallengePayload;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Protocol;
use KeroGuard\Storage\RateLimitCache;

/**
 * Stateless `POST /kg/challenge` handler (zero disk/SQLite writes).
 */
final readonly class ChallengeHandler
{
    private const string ACTION_PATTERN = '/^[a-z0-9][a-z0-9_.:-]{0,63}$/';

    public function __construct(
        private TenantRegistry $tenants,
        private KeyRing $keyRing,
        private ?Duration $ttl = null,
        private ?RateLimitCache $rateLimiter = null,
    ) {}

    public function handle(string $rawBody, ?string $originHeader, ?int $now = null, ?string $clientIp = null): HttpResponse
    {
        if (strlen($rawBody) > Protocol::MAX_PAYLOAD_BYTES) {
            return new HttpResponse(413, ['v' => Protocol::VERSION, 'error' => 'payload_too_large']);
        }

        try {
            $data = json_decode($rawBody, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_json']);
        }

        if (!is_array($data) || ($data['v'] ?? null) !== Protocol::VERSION) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'unsupported_version']);
        }

        $siteId = is_string($data['siteId'] ?? null) ? $data['siteId'] : '';
        $action = is_string($data['action'] ?? null) ? $data['action'] : '';
        if ($siteId === '' || preg_match(self::ACTION_PATTERN, $action) !== 1) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_parameters']);
        }

        $site = $this->tenants->findBySiteId($siteId);
        if ($site === null) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'unknown_site'], ['Vary' => 'Origin']);
        }

        $normalizedOrigin = CorsGuard::validateOriginForSite($originHeader, $site);
        if ($normalizedOrigin === null) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'origin_not_allowed'], ['Vary' => 'Origin']);
        }

        $iat = $now ?? time();
        $ttlDuration = $this->ttl ?? Duration::fromSeconds(Protocol::DEFAULT_CHALLENGE_TTL_SECONDS);
        $exp = $iat + $ttlDuration->seconds;

        $cid = Base64Url::encode(random_bytes(16));
        $salt = bin2hex(random_bytes(16));
        $kid = $this->keyRing->activeKid();
        $profile = $site->defaultPowProfile;

        $difficultyBoost = 0;
        if ($this->rateLimiter !== null && $clientIp !== null && $clientIp !== '') {
            $difficultyBoost = $this->rateLimiter->recordAndDifficultyBoost(
                $site->siteId,
                $clientIp,
                $site->optInCollective,
                $iat,
            );
        }

        if ($profile === PowVerifier::PROFILE_ARGON2ID_LITE) {
            $k = 1;
            $d = clamp($site->defaultPowDifficulty + $difficultyBoost, 4, 8);
            $m = clamp($site->defaultArgon2MemoryKib, 1024, 4096);
            $t = 1;
        } else {
            $profile = PowVerifier::PROFILE_BLAKE2B_K16;
            $k = Protocol::BLAKE2B_DEFAULT_K;
            $d = clamp($site->defaultPowDifficulty + $difficultyBoost, 8, 18);
            $m = 0;
            $t = 0;
        }

        $originHash = ChallengeMac::originHash($normalizedOrigin);
        $macKey = $this->keyRing->deriveChallengeMacKey($site->siteId, $kid);
        $mac = ChallengeMac::compute(
            $macKey,
            $kid,
            $site->siteId,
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

        $payload = new ChallengePayload(
            v: Protocol::VERSION,
            cid: $cid,
            kid: $kid,
            salt: $salt,
            profile: $profile,
            k: $k,
            d: $d,
            m: $m,
            t: $t,
            iat: $iat,
            exp: $exp,
            mac: $mac,
        );

        return new HttpResponse(
            statusCode: 200,
            body: $payload->toArray(),
            headers: CorsGuard::headersForAllowedOrigin($normalizedOrigin),
        );
    }
}
