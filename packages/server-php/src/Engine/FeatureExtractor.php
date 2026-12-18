<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

/**
 * Server-side behavioral feature extractor (PHP 8.6).
 *
 * Implements Phase 2 requirements per PLAN_DESARROLLO_KEROGUARD.md §3.3 & AGENTS.md Invariants 2 & 9:
 * - Cross-coherence checks (server duration vs PoW vs trace vs field count).
 * - Deterministic JS-injection check (`isTrusted === false`, scoped strictly to JS injection, NOT CDP).
 * - 60/120 Hz pointermove cadence & coalescing coherence.
 * - Server-side CUSUM regime-change detector (human -> in-browser AI agent takeover).
 * - Accessibility-safe weighting: AT-shared signals (centered clicks, no pointerover/pointermove,
 *   autofill, smooth trajectories) receive tiny individual weights and NEVER block alone.
 */
final class FeatureExtractor
{
    private const int MIN_COHERENT_DURATION_MS = 350;

    public function classifySubgroup(?DecodedTrace $trace): Subgroup
    {
        if ($trace === null) {
            return Subgroup::Unknown;
        }
        if ($trace->autofillDetected) {
            return Subgroup::Autofill;
        }

        $mouseMoves = 0;
        $touchEvents = 0;
        $keyOrFocusEvents = 0;

        foreach ($trace->events as $ev) {
            if ($ev->pointerType === TraceEvent::POINTER_TOUCH) {
                $touchEvents++;
            } elseif ($ev->type === TraceEvent::TYPE_POINTERMOVE && $ev->pointerType === TraceEvent::POINTER_MOUSE) {
                $mouseMoves++;
            } elseif (
                $ev->type === TraceEvent::TYPE_KEYDOWN_META
                || $ev->type === TraceEvent::TYPE_FOCUS
                || $ev->type === TraceEvent::TYPE_INPUT_META
            ) {
                $keyOrFocusEvents++;
            }
        }

        if ($touchEvents > 0 || ($trace->touchCapable && $mouseMoves === 0)) {
            return Subgroup::TouchMobile;
        }
        if ($mouseMoves > 0) {
            return Subgroup::DesktopPointer;
        }
        if ($keyOrFocusEvents > 0) {
            return Subgroup::KeyboardAt;
        }
        return Subgroup::Unknown;
    }

    /**
     * @return list<Signal>
     */
    public function extractSignals(ServerContext $ctx): array
    {
        $signals = [
            new Signal('pow_ok', -0.45, ['powMs' => $ctx->declaredPowMs]),
        ];

        // Verified WCAG 2.2 AA step-up completion (accessible PoW path guarantees 0 blocks for AT users;
        // motor micro-challenge receives honestly bounded friction weight per Plan v2.0).
        if ($ctx->verifiedStepUpMode === 'accessible_pow') {
            $signals[] = new Signal('step_up_accessible_pow_ok', -2.40, ['mode' => 'accessible_pow']);
        } elseif ($ctx->verifiedStepUpMode === 'motor_alt') {
            $signals[] = new Signal('step_up_motor_ok', -1.35, ['mode' => 'motor_alt']);
        }

        if ($ctx->honeypotFilled) {
            // Moderate weight: never instant solo block in case of exotic autofill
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

        if ($ctx->traceMalformed) {
            $signals[] = new Signal('trace_malformed', 1.50, ['malformed' => true]);
            return $signals;
        }

        $trace = $ctx->trace;
        if ($trace === null) {
            return $signals;
        }

        $this->appendTraceSignals($ctx, $trace, $signals);
        return $signals;
    }

    /**
     * @param list<Signal> $signals
     */
    private function appendTraceSignals(ServerContext $ctx, DecodedTrace $trace, array &$signals): void
    {
        $untrustedCount = 0;
        $sumDtMs = 0;
        $inputOrKeyCount = 0;
        $focusCount = 0;
        $centeredClickCount = 0;
        $totalClickCount = 0;

        /** @var list<int> $mouseMoveDts */
        $mouseMoveDts = [];
        /** @var list<float> $mouseStepSpeeds */
        $mouseStepSpeeds = [];
        $coalescedCount = 0;
        $collinearRuns = 0;
        $prevDx = 0;
        $prevDy = 0;
        $hasPrevMove = false;

        foreach ($trace->events as $ev) {
            $sumDtMs += $ev->dtMs;
            if (!$ev->isTrusted) {
                $untrustedCount++;
            }

            if ($ev->type === TraceEvent::TYPE_INPUT_META || $ev->type === TraceEvent::TYPE_KEYDOWN_META) {
                $inputOrKeyCount++;
            } elseif ($ev->type === TraceEvent::TYPE_FOCUS) {
                $focusCount++;
            } elseif ($ev->type === TraceEvent::TYPE_CLICK) {
                $totalClickCount++;
                if ($ev->relXQ8 >= 126 && $ev->relXQ8 <= 130 && $ev->relYQ8 >= 126 && $ev->relYQ8 <= 130) {
                    $centeredClickCount++;
                }
            } elseif ($ev->type === TraceEvent::TYPE_POINTERMOVE && $ev->pointerType === TraceEvent::POINTER_MOUSE) {
                if ($ev->coalesced) {
                    $coalescedCount++;
                }
                $dt = $ev->dtMs;
                $mouseMoveDts[] = $dt;
                $dx = $ev->dxQ;
                $dy = $ev->dyQ;
                $dist = sqrt((float) (($dx * $dx) + ($dy * $dy)));
                $mouseStepSpeeds[] = $dist / (float) ($dt > 0 ? $dt : 1);

                if ($hasPrevMove && ($dx !== 0 || $dy !== 0)) {
                    if ((($prevDx * $dy) - ($prevDy * $dx)) === 0) {
                        $collinearRuns++;
                    }
                }
                if ($dx !== 0 || $dy !== 0) {
                    $prevDx = $dx;
                    $prevDy = $dy;
                    $hasPrevMove = true;
                }
            }
        }

        // 1. Deterministic JS-injection signal (note: CDP Input.dispatch* emits isTrusted=true)
        if ($untrustedCount > 0) {
            $signals[] = new Signal('untrusted_events', 2.20, ['count' => $untrustedCount]);
        }

        // 2. Cross-coherence: trace duration vs server elapsed time and sum(dtMs)
        if (
            ($ctx->serverDurationMs > 0 && $trace->durationMs > ($ctx->serverDurationMs + 5_000))
            || ($trace->durationMs > 2_000 && $sumDtMs > 0 && ($sumDtMs > ($trace->durationMs * 2.5) || $trace->durationMs > ($sumDtMs * 4)))
        ) {
            $signals[] = new Signal('trace_duration_mismatch', 1.15, [
                'traceDurationMs' => $trace->durationMs,
                'sumDtMs' => $sumDtMs,
                'serverDurationMs' => $ctx->serverDurationMs,
            ]);
        }

        // 3. Cross-coherence: multiple fields submitted without autofill or any input/focus trace
        if (
            $ctx->fieldCount >= 3
            && !$trace->autofillDetected
            && $inputOrKeyCount === 0
            && $focusCount === 0
            && count($mouseMoveDts) === 0
        ) {
            $signals[] = new Signal('fields_input_mismatch', 0.90, ['fieldCount' => $ctx->fieldCount]);
        }

        // 4. 60/120 Hz pointermove cadence coherence
        $moveCount = count($mouseMoveDts);
        if ($moveCount >= 15) {
            $meanDt = array_sum($mouseMoveDts) / (float) $moveCount;
            $varSum = 0.0;
            foreach ($mouseMoveDts as $dt) {
                $diff = (float) $dt - $meanDt;
                $varSum += $diff * $diff;
            }
            $variance = $varSum / (float) $moveCount;

            // Fixed synthetic timer loop (e.g., exact 10 ms intervals with ~0 variance)
            if ($meanDt >= 4.0 && $variance < 0.25 && $coalescedCount === 0) {
                $signals[] = new Signal('uniform_timer_cadence', 0.95, [
                    'moves' => $moveCount,
                    'meanDt' => round($meanDt, 2),
                    'variance' => round($variance, 4),
                ]);
            } elseif ($moveCount >= 20 && $collinearRuns >= (int) ($moveCount * 0.85)) {
                // Weak signal: smooth trajectories can also occur on trackpads/AT devices
                $signals[] = new Signal('smooth_path_weak', 0.30, [
                    'moves' => $moveCount,
                    'collinear' => $collinearRuns,
                ]);
            }
        }

        // 5. Server-side CUSUM regime-change detector (human -> in-browser AI agent takeover)
        if ($moveCount >= 24) {
            $cusumPeak = $this->computeCusumPeak($mouseStepSpeeds, $mouseMoveDts);
            if ($cusumPeak > 8.5) {
                $signals[] = new Signal('cusum_regime_shift', 1.05, ['peak' => round($cusumPeak, 2)]);
            }
        }

        // 6. Accessibility-safe weak signal (NEVER blocks alone!)
        if ($totalClickCount > 0 && $centeredClickCount === $totalClickCount && $moveCount === 0) {
            $signals[] = new Signal('centered_click_weak', 0.18, ['clicks' => $totalClickCount]);
        }
    }

    /**
     * Two-sided Page's CUSUM detecting abrupt kinematic regime shifts between the first
     * and second halves of a pointer session (e.g. human hands off to in-browser CUA).
     *
     * @param list<float> $speeds
     * @param list<int> $dts
     */
    private function computeCusumPeak(array $speeds, array $dts): float
    {
        $n = min(count($speeds), count($dts));
        $half = intdiv($n, 2);
        if ($half < 10) {
            return 0.0;
        }

        // Baseline mean & std on first half over composite cadence/speed feature
        $series = [];
        for ($i = 0; $i < $n; $i++) {
            $series[] = $speeds[$i] + (1.0 / (float) max(1, $dts[$i]));
        }

        $mean = 0.0;
        for ($i = 0; $i < $half; $i++) {
            $mean += $series[$i];
        }
        $mean /= (float) $half;

        $var = 0.0;
        for ($i = 0; $i < $half; $i++) {
            $d = $series[$i] - $mean;
            $var += $d * $d;
        }
        $std = sqrt($var / (float) $half);
        $scale = max($std, 0.15);

        $sPos = 0.0;
        $sNeg = 0.0;
        $peak = 0.0;
        $slack = 0.5;

        for ($i = $half; $i < $n; $i++) {
            $z = ($series[$i] - $mean) / $scale;
            $sPos = max(0.0, $sPos + $z - $slack);
            $sNeg = max(0.0, $sNeg - $z - $slack);
            $cur = max($sPos, $sNeg);
            if ($cur > $peak) {
                $peak = $cur;
            }
        }

        return $peak;
    }
}
