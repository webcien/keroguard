<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use JsonException;
use Time\Duration;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\Base64Url;
use KeroGuard\Crypto\ChallengeMac;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PasetoV4;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Crypto\StepUpTicket;
use KeroGuard\Crypto\WebBotAuthVerifier;
use KeroGuard\Engine\RiskPipeline;
use KeroGuard\Engine\ServerContext;
use KeroGuard\Engine\TraceDecoder;
use KeroGuard\Engine\Verdict;
use KeroGuard\Protocol;
use KeroGuard\Storage\SecurityStoreInterface;
use KeroGuard\Storage\ShadowStatsStore;

/**
 * Zero-oracle `POST /kg/verify` handler enforcing strict cheap->expensive order:
 * 1) Size <= 16 KB + valid JSON + v=1
 * 2) siteId + allowed Origin (Uri\WhatWg\Url)
 * 3) TTL + keyed ChallengeMac (hash_equals)
 * 4) PoW verification (< 0.2 ms standard / 1-5 ms Argon2id)
 * 5) Single atomic INSERT in spent_challenges (409 on replay)
 * 6) Server-side scoring -> opaque PASETO v4.local token (NEVER exposes verdict/score/reasons)
 */
final readonly class VerifyHandler
{
    private const string ACTION_PATTERN = '/^[a-z0-9][a-z0-9_.:-]{0,63}$/';

    public function __construct(
        private TenantRegistry $tenants,
        private KeyRing $keyRing,
        private PowVerifier $powVerifier,
        private SecurityStoreInterface $store,
        private RiskPipeline $pipeline = new RiskPipeline(),
        private ?Duration $tokenTtl = null,
        private ?ShadowStatsStore $shadowStats = null,
        private int $stepUpJitterPercent = 100,
        private ?WebBotAuthVerifier $webBotAuth = null,
    ) {}

    /**
     * @param array<string, string> $requestHeaders Optional lowercase headers for IETF Web Bot Auth verification
     */
    public function handle(
        string $rawBody,
        ?string $originHeader,
        ?int $now = null,
        array $requestHeaders = [],
        string $authority = '',
    ): HttpResponse
    {
        $startNs = hrtime(true);

        // 1) Size <= 16 KB and strict JSON syntax
        if (strlen($rawBody) > Protocol::MAX_PAYLOAD_BYTES) {
            return new HttpResponse(413, ['v' => Protocol::VERSION, 'error' => 'payload_too_large']);
        }

        try {
            $data = json_decode($rawBody, true, 12, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_json']);
        }

        if (!is_array($data) || ($data['v'] ?? null) !== Protocol::VERSION) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'unsupported_version']);
        }

        $siteId = is_string($data['siteId'] ?? null) ? $data['siteId'] : '';
        $action = is_string($data['action'] ?? null) ? $data['action'] : '';
        $cid = is_string($data['cid'] ?? null) ? $data['cid'] : '';
        $kid = is_string($data['kid'] ?? null) ? $data['kid'] : '';
        $salt = is_string($data['salt'] ?? null) ? $data['salt'] : '';
        $profile = is_string($data['profile'] ?? null) ? $data['profile'] : '';
        $mac = is_string($data['mac'] ?? null) ? $data['mac'] : '';
        $k = is_int($data['k'] ?? null) ? $data['k'] : -1;
        $d = is_int($data['d'] ?? null) ? $data['d'] : -1;
        $m = is_int($data['m'] ?? null) ? $data['m'] : -1;
        $t = is_int($data['t'] ?? null) ? $data['t'] : -1;
        $iat = is_int($data['iat'] ?? null) ? $data['iat'] : -1;
        $exp = is_int($data['exp'] ?? null) ? $data['exp'] : -1;

        $solutionsRaw = $data['solutions'] ?? null;
        if (
            $siteId === ''
            || preg_match(self::ACTION_PATTERN, $action) !== 1
            || $cid === ''
            || $kid === ''
            || $salt === ''
            || $profile === ''
            || $mac === ''
            || $k < 1
            || $d < 1
            || $m < 0
            || $t < 0
            || $iat < 0
            || $exp <= $iat
            || !is_array($solutionsRaw)
        ) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_parameters']);
        }

        $solutions = [];
        foreach ($solutionsRaw as $item) {
            if (!is_int($item) || $item < 0) {
                return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_solutions']);
            }
            $solutions[] = $item;
        }

        // 2) siteId + allowed Origin
        $site = $this->tenants->findBySiteId($siteId);
        if ($site === null) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'unknown_site'], ['Vary' => 'Origin']);
        }

        $normalizedOrigin = CorsGuard::validateOriginForSite($originHeader, $site);
        if ($normalizedOrigin === null) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'origin_not_allowed'], ['Vary' => 'Origin']);
        }

        $corsHeaders = CorsGuard::headersForAllowedOrigin($normalizedOrigin);

        // 3) Keyed ChallengeMac + TTL
        $currentTime = $now ?? time();
        if ($currentTime > $exp || $currentTime < ($iat - 5)) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'challenge_expired'], $corsHeaders);
        }

        if (!$this->keyRing->hasKid($kid)) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'invalid_mac'], $corsHeaders);
        }

        $originHash = ChallengeMac::originHash($normalizedOrigin);
        $macKey = $this->keyRing->deriveChallengeMacKey($site->siteId, $kid);
        $macOk = ChallengeMac::verify(
            $macKey,
            $mac,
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
        if (!$macOk) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'invalid_mac'], $corsHeaders);
        }

        // 4) PoW verification (before any SQLite write)
        if (!$this->powVerifier->verify($profile, $salt, $cid, $k, $d, $m, $t, $solutions)) {
            return new HttpResponse(403, ['v' => Protocol::VERSION, 'error' => 'invalid_proof'], $corsHeaders);
        }

        // 5) Single atomic INSERT in spent_challenges (zero TOCTOU)
        if (!$this->store->consumeChallenge($site->siteId, $cid, $exp, $currentTime)) {
            return new HttpResponse(409, ['v' => Protocol::VERSION, 'error' => 'challenge_spent'], $corsHeaders);
        }

        // 6) Server-side trace decode, extraction, and additive log-odds scoring
        // Note: decoded trace is kept strictly in RAM and discarded immediately after scoring.
        $declaredPowMs = is_int($data['powMs'] ?? null) ? $data['powMs'] : null;
        $honeypotFilled = ($data['honeypotFilled'] ?? false) === true;
        $fieldCount = is_int($data['fieldCount'] ?? null) && $data['fieldCount'] >= 0 ? $data['fieldCount'] : 0;
        $formSchemaHash = is_string($data['formSchemaHash'] ?? null) && $data['formSchemaHash'] !== ''
            ? $data['formSchemaHash']
            : null;
        $formHash = is_string($data['formHash'] ?? null) && $data['formHash'] !== ''
            ? $data['formHash']
            : null;

        $eventsRaw = is_string($data['events'] ?? null) ? $data['events'] : '';
        $decodedTrace = null;
        $traceMalformed = false;
        if ($eventsRaw !== '') {
            $decodedTrace = TraceDecoder::decodeBase64Url($eventsRaw);
            if ($decodedTrace === null) {
                $traceMalformed = true;
            }
        }

        // Optional chained step-up verification (already passed PoW & atomic cid consumption above)
        $verifiedStepUpMode = null;
        $stepUpRaw = $data['stepUp'] ?? null;
        if (is_array($stepUpRaw)) {
            $ticketStr = is_string($stepUpRaw['ticket'] ?? null) ? $stepUpRaw['ticket'] : '';
            $mode = is_string($stepUpRaw['mode'] ?? null) ? $stepUpRaw['mode'] : '';
            $ticket = StepUpTicket::verify(
                $ticketStr,
                fn (string $tkid): ?string => $this->keyRing->hasKid($tkid)
                    ? $this->keyRing->deriveChallengeMacKey($site->siteId, $tkid)
                    : null,
                $site->siteId,
                $originHash,
                $action,
                $cid,
                $currentTime,
            );
            if ($ticket !== null) {
                if ($mode === StepUpTicket::MODE_ACCESSIBLE_POW) {
                    $verifiedStepUpMode = StepUpTicket::MODE_ACCESSIBLE_POW;
                } elseif (
                    $mode === StepUpTicket::MODE_MOTOR_ALT
                    && is_int($stepUpRaw['selected'] ?? null)
                    && $stepUpRaw['selected'] === $ticket->motorTarget
                ) {
                    $verifiedStepUpMode = StepUpTicket::MODE_MOTOR_ALT;
                }
            }
        }

        $signedAgentId = null;
        if ($this->webBotAuth !== null && $requestHeaders !== [] && $authority !== '') {
            $signedAgentId = $this->webBotAuth->verify($requestHeaders, $authority, $currentTime);
        }

        $serverDurationMs = max(0, ($currentTime - $iat) * 1000);
        $ctx = new ServerContext(
            powValid: true,
            serverDurationMs: $serverDurationMs,
            declaredPowMs: $declaredPowMs,
            honeypotFilled: $honeypotFilled,
            signedAgentId: $signedAgentId,
            trace: $decodedTrace,
            traceMalformed: $traceMalformed,
            fieldCount: $fieldCount,
            verifiedStepUpMode: $verifiedStepUpMode,
        );

        $elapsedNs = max(0, hrtime(true) - $startNs);
        $elapsed = Duration::fromNanoseconds($elapsedNs);
        $policy = $site->policyFor($action);
        $result = $this->pipeline->evaluate($ctx, $policy, $elapsed, $currentTime);

        if ($this->shadowStats !== null) {
            $this->shadowStats->record($site->siteId, $this->pipeline->subgroupFor($decodedTrace), $result, $currentTime);
        }

        // Gray-zone progressive step-up (with jitter, only on first attempt — never loops infinitely)
        if (
            $verifiedStepUpMode === null
            && $result->verdict === Verdict::StepUp
            && $this->shouldEmitStepUp()
        ) {
            return $this->buildStepUpResponse(
                $site->siteId,
                $originHash,
                $action,
                $cid,
                $profile,
                $d,
                $m,
                $currentTime,
                $corsHeaders,
            );
        }

        $tokenTtl = $this->tokenTtl ?? Duration::fromSeconds(Protocol::DEFAULT_TOKEN_TTL_SECONDS);
        $tokenExp = $currentTime + $tokenTtl->seconds;
        $jti = Base64Url::encode(random_bytes(16));
        $activeKid = $this->keyRing->activeKid();

        $claims = [
            'v' => Protocol::VERSION,
            'jti' => $jti,
            'site_id' => $site->siteId,
            'action' => $action,
            'origin_hash' => $originHash,
            'form_schema_hash' => $formSchemaHash,
            'form_hash' => $formHash,
            'verdict' => $result->verdict->value,
            'class' => $result->classification->value,
            'risk_score' => round($result->riskScore, 4),
            'reasons' => $result->reasons,
            'monitor_mode' => $result->monitorMode,
            'iat' => $currentTime,
            'exp' => $tokenExp,
        ];

        if ($site->usePublicTokens) {
            $kp = $this->keyRing->deriveEd25519Keypair($activeKid);
            $token = PasetoV4::signPublic($claims, $kp['secretKey'], $activeKid, $site->siteId, $originHash);
        } else {
            $pasetoKey = $this->keyRing->derivePasetoLocalKey($site->siteId, $activeKid);
            $token = PasetoV4::encryptLocal($claims, $pasetoKey, $activeKid, $site->siteId, $originHash);
        }

        // ZERO ORACLES: never expose verdict, class, riskScore, reasons, deny, or honeypot to browser!
        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'status' => 'ready',
                'token' => $token,
                'exp' => $tokenExp,
            ],
            headers: $corsHeaders,
        );
    }

    private function shouldEmitStepUp(): bool
    {
        $pct = clamp($this->stepUpJitterPercent, 0, 100);
        if ($pct <= 0) {
            return false;
        }
        if ($pct >= 100) {
            return true;
        }
        return random_int(1, 100) <= $pct;
    }

    /**
     * @param array<string, string> $corsHeaders
     */
    private function buildStepUpResponse(
        string $siteId,
        string $originHash,
        string $action,
        string $parentCid,
        string $profile,
        int $prevDifficulty,
        int $prevMem,
        int $now,
        array $corsHeaders,
    ): HttpResponse {
        $activeKid = $this->keyRing->activeKid();
        $macKey = $this->keyRing->deriveChallengeMacKey($siteId, $activeKid);
        $chainedCid = Base64Url::encode(random_bytes(16));
        $salt = bin2hex(random_bytes(16));
        $stepUpExp = $now + 300; // Generous 5-minute window — accessible PoW imposes NO tight countdown (WCAG 2.2.1)

        if ($profile === PowVerifier::PROFILE_ARGON2ID_LITE) {
            $k = 1;
            $d = clamp($prevDifficulty + 1, 5, 8);
            $m = clamp($prevMem > 0 ? $prevMem : 1024, 1024, 4096);
            $t = 1;
        } else {
            $profile = PowVerifier::PROFILE_BLAKE2B_K16;
            $k = Protocol::BLAKE2B_DEFAULT_K;
            $d = clamp($prevDifficulty + 2, 10, 18);
            $m = 0;
            $t = 0;
        }

        $chainedMac = ChallengeMac::compute(
            $macKey,
            $activeKid,
            $siteId,
            $originHash,
            $action,
            $chainedCid,
            $salt,
            $profile,
            $k,
            $d,
            $m,
            $t,
            $now,
            $stepUpExp,
        );

        $motorSpec = StepUpTicket::createMotorSpec();
        $ticket = (new StepUpTicket(
            kid: $activeKid,
            siteId: $siteId,
            originHash: $originHash,
            action: $action,
            parentCid: $parentCid,
            chainedCid: $chainedCid,
            motorVariant: $motorSpec['variant'],
            motorTarget: $motorSpec['target'],
            motorSlots: $motorSpec['slots'],
            exp: $stepUpExp,
        ))->sign($macKey);

        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'status' => 'step_up',
                'mode' => StepUpTicket::MODE_ACCESSIBLE_POW,
                'ticket' => $ticket,
                'motorSpec' => $motorSpec,
                'challenge' => [
                    'v' => Protocol::VERSION,
                    'cid' => $chainedCid,
                    'kid' => $activeKid,
                    'salt' => $salt,
                    'profile' => $profile,
                    'k' => $k,
                    'd' => $d,
                    'm' => $m,
                    't' => $t,
                    'iat' => $now,
                    'exp' => $stepUpExp,
                    'mac' => $chainedMac,
                ],
            ],
            headers: $corsHeaders,
        );
    }
}
