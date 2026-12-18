<?php

declare(strict_types=1);

/**
 * KeroGuard Phase 5 Subgroup Statistical Calibration & Wilson 95% CI Report (`tests/redteam/calibrate.php`).
 *
 * Per PLAN_DESARROLLO_KEROGUARD.md Phase 5:
 * - Reports real per-subgroup rates (desktop, mobile, keyboard/AT, autofill, bots, headless, CUA)
 *   with explicit 95% Wilson score confidence intervals (NOT a single synthetic AUC).
 * - Verifies strict 0% false-positive blocks on Assistive Technology (`keyboard_at`) and `autofill`.
 */

require dirname(__DIR__, 2) . '/packages/server-php/vendor/autoload.php';

use Time\Duration;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Engine\DecodedTrace;
use KeroGuard\Engine\FeatureExtractor;
use KeroGuard\Engine\RiskPipeline;
use KeroGuard\Engine\ServerContext;
use KeroGuard\Engine\TraceEvent;
use KeroGuard\Engine\Verdict;
use KeroGuard\Storage\ShadowStatsStore;

/**
 * Computes 95% Wilson score confidence interval [low, high] in percentage (0..100).
 *
 * @return array{rate: float, low: float, high: float}
 */
function wilson95(int $successes, int $n): array
{
    if ($n <= 0) {
        return ['rate' => 0.0, 'low' => 0.0, 'high' => 0.0];
    }
    $z = 1.959963984540054;
    $p = $successes / $n;
    $z2 = $z * $z;
    $denom = 1.0 + ($z2 / $n);
    $center = ($p + ($z2 / (2.0 * $n))) / $denom;
    $half = ($z * sqrt((($p * (1.0 - $p)) / $n) + ($z2 / (4.0 * $n * $n)))) / $denom;

    return [
        'rate' => $p * 100.0,
        'low' => max(0.0, ($center - $half) * 100.0),
        'high' => min(100.0, ($center + $half) * 100.0),
    ];
}

$pipeline = new RiskPipeline(new FeatureExtractor());
$policy = new ActionPolicy(action: 'signup', allowThreshold: 0.45, blockThreshold: 0.80, monitorMode: false, honeypotOnHighRisk: true);

$nPerCohort = 100;
$cohorts = [
    'human_desktop_pointer' => static function (int $i): ServerContext {
        $events = [];
        for ($j = 0; $j < 30; $j++) {
            $events[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, true, TraceEvent::POINTER_MOUSE, ($j % 4) === 0, 14 + (($i + $j) % 9), (($i + $j) % 9) - 4, (($j * 3) % 7) - 3, 255, 255);
        }
        $events[] = new TraceEvent(TraceEvent::TYPE_FOCUS, true, TraceEvent::POINTER_UNKNOWN, false, 120, 0, 0, 255, 255);
        $events[] = new TraceEvent(TraceEvent::TYPE_KEYDOWN_META, true, TraceEvent::POINTER_UNKNOWN, false, 160, 0, 0, 255, 255);
        $events[] = new TraceEvent(TraceEvent::TYPE_INPUT_META, true, TraceEvent::POINTER_UNKNOWN, false, 8, 0, 0, 255, 255);
        $events[] = new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_MOUSE, false, 240, 0, 0, 80 + ($i % 90), 90 + ($i % 70));
        return new ServerContext(true, 2800 + ($i * 15), 110 + ($i % 90), false, null, new DecodedTrace(false, false, false, 2600, $events), false, 3);
    },
    'human_touch_mobile' => static function (int $i): ServerContext {
        $events = [
            new TraceEvent(TraceEvent::TYPE_POINTERDOWN, true, TraceEvent::POINTER_TOUCH, false, 180, 0, 0, 100 + ($i % 50), 110 + ($i % 40)),
            new TraceEvent(TraceEvent::TYPE_POINTERUP, true, TraceEvent::POINTER_TOUCH, false, 65, 1, -1, 101 + ($i % 50), 109 + ($i % 40)),
            new TraceEvent(TraceEvent::TYPE_FOCUS, true, TraceEvent::POINTER_UNKNOWN, false, 12, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_INPUT_META, true, TraceEvent::POINTER_UNKNOWN, false, 350, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_TOUCH, false, 400, 0, 0, 120, 130),
        ];
        return new ServerContext(true, 3100 + ($i * 10), 180 + ($i % 100), false, null, new DecodedTrace(false, true, false, 2900, $events), false, 3);
    },
    'human_keyboard_at' => static function (int $i): ServerContext {
        $events = [
            new TraceEvent(TraceEvent::TYPE_FOCUS, true, TraceEvent::POINTER_UNKNOWN, false, 400, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_KEYDOWN_META, true, TraceEvent::POINTER_UNKNOWN, false, 220, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_INPUT_META, true, TraceEvent::POINTER_UNKNOWN, false, 5, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_UNKNOWN, false, 550, 0, 0, 128, 128),
        ];
        return new ServerContext(true, 4200 + ($i * 20), 150, false, null, new DecodedTrace(true, false, false, 4000, $events), false, 3);
    },
    'human_autofill_pm' => static function (int $i): ServerContext {
        $events = [
            new TraceEvent(TraceEvent::TYPE_FOCUS, true, TraceEvent::POINTER_UNKNOWN, false, 300, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_INPUT_META, true, TraceEvent::POINTER_UNKNOWN, false, 10, 0, 0, 255, 255),
            new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_MOUSE, false, 700, 0, 0, 128, 128),
        ];
        return new ServerContext(true, 1600 + ($i * 10), 120, false, null, new DecodedTrace(false, false, true, 1500, $events), false, 4);
    },
    'adversary_bot_script' => static function (): ServerContext {
        return new ServerContext(false, 50, null, true, null, null, false, 3);
    },
    'adversary_headless_js' => static function (): ServerContext {
        $events = [];
        for ($j = 0; $j < 20; $j++) {
            $events[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, false, TraceEvent::POINTER_MOUSE, false, 10, 4, 2, 255, 255);
        }
        return new ServerContext(true, 220, 90, false, null, new DecodedTrace(false, false, false, 200, $events), false, 3);
    },
    'adversary_cua_cusum' => static function (int $i): ServerContext {
        $events = [];
        for ($j = 0; $j < 20; $j++) {
            $events[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, true, TraceEvent::POINTER_MOUSE, ($j % 4) === 0, 16 + ($j % 5), 1 + ($j % 2), ($j % 3) - 1, 255, 255);
        }
        for ($j = 0; $j < 20; $j++) {
            $events[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, true, TraceEvent::POINTER_MOUSE, false, 4, 22 + ($i % 4), 17, 255, 255);
        }
        return new ServerContext(true, 290, 120, true, null, new DecodedTrace(false, false, false, 440, $events), false, 3);
    },
];

echo "Subgroup Calibration Report (n={$nPerCohort} per cohort, Wilson 95% CI, monitorMode=false)\n";
echo str_repeat('-', 96) . "\n";
printf("%-24s | %8s | %22s | %22s | %8s\n", 'Cohort', 'Allow', 'Step-Up (95% CI)', 'Blocked/HP (95% CI)', 'AvgRisk');
echo str_repeat('-', 96) . "\n";

$atBlocks = 0;
foreach ($cohorts as $name => $factory) {
    $allow = 0;
    $stepUp = 0;
    $blocked = 0;
    $sumRisk = 0.0;

    for ($i = 0; $i < $nPerCohort; $i++) {
        $res = $pipeline->evaluate($factory($i), $policy, Duration::fromMilliseconds(1));
        $sumRisk += $res->riskScore;
        if ($res->verdict === Verdict::Allow) {
            $allow++;
        } elseif ($res->verdict === Verdict::StepUp) {
            $stepUp++;
        } else {
            $blocked++;
        }
    }

    if ($name === 'human_keyboard_at' || $name === 'human_autofill_pm') {
        $atBlocks += $blocked;
    }

    $suCi = wilson95($stepUp, $nPerCohort);
    $blCi = wilson95($blocked, $nPerCohort);
    printf(
        "%-24s | %5.1f%%   | %5.1f%% [%5.1f, %5.1f] | %5.1f%% [%5.1f, %5.1f] | %7.3f\n",
        $name,
        ($allow / $nPerCohort) * 100.0,
        $suCi['rate'],
        $suCi['low'],
        $suCi['high'],
        $blCi['rate'],
        $blCi['low'],
        $blCi['high'],
        $sumRisk / $nPerCohort,
    );
}

$shadowPath = dirname(__DIR__, 2) . '/keroguard-data/sqlite';
if (is_file($shadowPath . '/shadow_stats.sqlite')) {
    $shadow = new ShadowStatsStore($shadowPath);
    $summary = $shadow->summaryForSite('kg_local_demo');
    echo "\nLive Local Shadow Mode Aggregates (kg_local_demo):\n";
    echo json_encode($summary, JSON_PRETTY_PRINT) . "\n";
}

if ($atBlocks > 0) {
    fwrite(STDERR, "CRITICAL FAILURE: Assistive Technology / Autofill cohort experienced {$atBlocks} blocks!\n");
    exit(1);
}
echo "\nAT / Autofill Zero-Block Gate: PASS (0 blocks across keyboard_at & autofill).\n";
