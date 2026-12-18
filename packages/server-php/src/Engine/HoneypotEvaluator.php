<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

/**
 * Phase 1 signal extractor: PoW confirmation, autofill-safe honeypot, and minimum fill time.
 *
 * Per AGENTS.md Invariant 9:
 * - Honeypot receives moderate weight (never instant solo block in case of exotic autofill).
 * - Full behavioral trace extraction (60/120 Hz coalescing, CUSUM) lands in Phase 2.
 */
final class HoneypotEvaluator
{
    private const int MIN_COHERENT_DURATION_MS = 350;

    /**
     * @return list<Signal>
     */
    public function extractSignals(ServerContext $ctx): array
    {
        $signals = [
            new Signal('pow_ok', -0.45, ['powMs' => $ctx->declaredPowMs]),
        ];

        if ($ctx->honeypotFilled) {
            // Moderate weight: never instant solo deny without corroboration
            $signals[] = new Signal('honeypot_filled', 1.35, ['filled' => true]);
        }

        if ($ctx->serverDurationMs >= 0 && $ctx->serverDurationMs < self::MIN_COHERENT_DURATION_MS) {
            $signals[] = new Signal('fast_submit_duration', 0.85, ['serverDurationMs' => $ctx->serverDurationMs]);
        }

        if (
            $ctx->declaredPowMs !== null
            && $ctx->declaredPowMs > 0
            && $ctx->serverDurationMs >= 0
            && $ctx->declaredPowMs > ($ctx->serverDurationMs + 2_000)
        ) {
            $signals[] = new Signal('timing_mismatch', 1.40, [
                'declaredPowMs' => $ctx->declaredPowMs,
                'serverDurationMs' => $ctx->serverDurationMs,
            ]);
        }

        return $signals;
    }
}
