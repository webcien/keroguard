<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use JsonException;
use SensitiveParameter;
use KeroGuard\Protocol;

/**
 * Signed, tamper-proof ticket binding a first-attempt gray-zone `/kg/verify`
 * response to its chained `step_up` challenge (`new cid` + rotating single-pointer motor spec).
 *
 * Uses keyed BLAKE2b-256 (`sodium_crypto_generichash`) with constant-time `hash_equals`.
 */
final readonly class StepUpTicket
{
    public const string MODE_ACCESSIBLE_POW = 'accessible_pow';
    public const string MODE_MOTOR_ALT = 'motor_alt';

    public const string VARIANT_SINGLE_TAP = 'single_tap_target';
    public const string VARIANT_STEP_SLIDER = 'step_slider_buttons';

    public function __construct(
        public string $kid,
        public string $siteId,
        public string $originHash,
        public string $action,
        public string $parentCid,
        public string $chainedCid,
        public string $motorVariant,
        public int $motorTarget,
        public int $motorSlots,
        public int $exp,
    ) {}

    /**
     * @return array{variant: string, target: int, slots: int}
     */
    public static function createMotorSpec(): array
    {
        $variant = random_int(0, 1) === 0 ? self::VARIANT_SINGLE_TAP : self::VARIANT_STEP_SLIDER;
        $slots = 5;
        $target = random_int(0, $slots - 1);
        return [
            'variant' => $variant,
            'target' => $target,
            'slots' => $slots,
        ];
    }

    public function sign(#[SensitiveParameter] string $tenantMacKey): string
    {
        $payload = [
            'v' => Protocol::VERSION,
            'kid' => $this->kid,
            'sid' => $this->siteId,
            'oh' => $this->originHash,
            'act' => $this->action,
            'pcid' => $this->parentCid,
            'ccid' => $this->chainedCid,
            'mv' => $this->motorVariant,
            'mt' => $this->motorTarget,
            'ms' => $this->motorSlots,
            'exp' => $this->exp,
        ];
        $encoded = Base64Url::encode(json_encode($payload, JSON_THROW_ON_ERROR));
        $mac = Base64Url::encode(sodium_crypto_generichash('kg:stepup:v1|' . $encoded, $tenantMacKey, 32));
        return $encoded . '.' . $mac;
    }

    /**
     * @param callable(string): ?string $keyResolver
     */
    public static function verify(
        string $ticket,
        callable $keyResolver,
        string $expectedSiteId,
        string $expectedOriginHash,
        string $expectedAction,
        string $expectedChainedCid,
        int $now,
    ): ?self {
        $parts = explode('.', $ticket);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            return null;
        }

        try {
            $raw = Base64Url::decode($parts[0]);
            $data = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|JsonException) {
            return null;
        }

        if (!is_array($data) || ($data['v'] ?? null) !== Protocol::VERSION) {
            return null;
        }

        $kid = is_string($data['kid'] ?? null) ? $data['kid'] : '';
        $sid = is_string($data['sid'] ?? null) ? $data['sid'] : '';
        $oh = is_string($data['oh'] ?? null) ? $data['oh'] : '';
        $act = is_string($data['act'] ?? null) ? $data['act'] : '';
        $pcid = is_string($data['pcid'] ?? null) ? $data['pcid'] : '';
        $ccid = is_string($data['ccid'] ?? null) ? $data['ccid'] : '';
        $mv = is_string($data['mv'] ?? null) ? $data['mv'] : '';
        $mt = is_int($data['mt'] ?? null) ? $data['mt'] : -1;
        $ms = is_int($data['ms'] ?? null) ? $data['ms'] : -1;
        $exp = is_int($data['exp'] ?? null) ? $data['exp'] : 0;

        if ($kid === '' || $exp < $now || $sid !== $expectedSiteId || $act !== $expectedAction || $ccid !== $expectedChainedCid) {
            return null;
        }
        if (!hash_equals($expectedOriginHash, $oh)) {
            return null;
        }

        $macKey = $keyResolver($kid);
        if (!is_string($macKey) || strlen($macKey) !== 32) {
            return null;
        }

        $expectedMac = Base64Url::encode(sodium_crypto_generichash('kg:stepup:v1|' . $parts[0], $macKey, 32));
        if (!hash_equals($expectedMac, $parts[1])) {
            return null;
        }

        return new self(
            kid: $kid,
            siteId: $sid,
            originHash: $oh,
            action: $act,
            parentCid: $pcid,
            chainedCid: $ccid,
            motorVariant: $mv,
            motorTarget: $mt,
            motorSlots: $ms,
            exp: $exp,
        );
    }
}
