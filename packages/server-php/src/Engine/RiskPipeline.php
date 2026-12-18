<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

use Time\Duration;
use KeroGuard\Config\ActionPolicy;

/**
 * Explainable additive log-odds scoring pipeline in idiomatic PHP 8.6
 * (`|>`, PFA `?`, `clamp()`, `\Time\Duration`, `#[\NoDiscard]`).
 */
final readonly class RiskPipeline
{
    public function __construct(
        private FeatureExtractor $extractor = new FeatureExtractor(),
    ) {}

    #[\NoDiscard('Debes inspeccionar o invocar assertAllowed() sobre el resultado de KeroGuard.')]
    public function evaluate(
        ServerContext $ctx,
        ActionPolicy $policy,
        Duration $elapsed,
        ?int $evaluatedAt = null,
    ): VerificationResult {
        $now = $evaluatedAt ?? time();

        // Early return: invalid PoW is rejected without scoring
        if (!$ctx->powValid) {
            return new VerificationResult(
                verdict: Verdict::Deny,
                classification: TrafficClass::BotScript,
                riskScore: 1.0,
                reasons: ['pow_invalid'],
                evaluatedAt: $now,
                elapsed: $elapsed,
                monitorMode: $policy->monitorMode,
            );
        }

        // Signed agent (IETF Web Bot Auth)
        if ($ctx->signedAgentId !== null) {
            $verdict = match ($policy->signedAgentPolicy) {
                'allow' => Verdict::Allow,
                'deny' => Verdict::Deny,
                default => Verdict::StepUp,
            };

            return new VerificationResult(
                verdict: $verdict,
                classification: TrafficClass::SignedAgent,
                riskScore: $verdict === Verdict::Allow ? 0.05 : 0.95,
                reasons: ['web_bot_auth:' . $ctx->signedAgentId],
                evaluatedAt: $now,
                elapsed: $elapsed,
                monitorMode: $policy->monitorMode,
            );
        }

        $signals = $this->extractor->extractSignals($ctx);

        /** @var float $riskScore */
        $riskScore = $signals
            |> $this->sumLogOdds(?, $policy->priorLogOdds)
            |> $this->sigmoid(?)
            |> clamp(?, 0.0, 1.0);

        $reasons = array_values(array_map(
            static fn (Signal $s): string => $s->code,
            array_filter($signals, static fn (Signal $s): bool => abs($s->logOdds) >= 0.15),
        ));

        $classification = $this->classify($riskScore, $reasons);

        $verdict = match (true) {
            $policy->monitorMode => Verdict::Allow,
            $riskScore < $policy->allowThreshold => Verdict::Allow,
            $riskScore < $policy->blockThreshold => Verdict::StepUp,
            $policy->honeypotOnHighRisk => Verdict::Honeypot,
            default => Verdict::Deny,
        };

        return new VerificationResult(
            verdict: $verdict,
            classification: $classification,
            riskScore: $riskScore,
            reasons: $reasons,
            evaluatedAt: $now,
            elapsed: $elapsed,
            monitorMode: $policy->monitorMode,
        );
    }

    public function subgroupFor(?DecodedTrace $trace): Subgroup
    {
        return $this->extractor->classifySubgroup($trace);
    }

    /**
     * @param list<Signal> $signals
     */
    private function sumLogOdds(array $signals, float $prior): float
    {
        $total = $prior;
        foreach ($signals as $signal) {
            $total += $signal->logOdds;
        }
        return $total;
    }

    private function sigmoid(float $x): float
    {
        return 1.0 / (1.0 + exp(-$x));
    }

    /**
     * @param list<string> $reasons
     */
    private function classify(float $riskScore, array $reasons): TrafficClass
    {
        if (in_array('cusum_regime_shift', $reasons, true) && $riskScore >= 0.45) {
            return TrafficClass::AiAgentCua;
        }
        if (
            in_array('untrusted_events', $reasons, true)
            || in_array('timing_mismatch', $reasons, true)
            || in_array('uniform_timer_cadence', $reasons, true)
            || in_array('trace_duration_mismatch', $reasons, true)
        ) {
            return TrafficClass::AutomationHeadless;
        }
        if ($riskScore >= 0.70) {
            return TrafficClass::BotScript;
        }
        return TrafficClass::Human;
    }
}
