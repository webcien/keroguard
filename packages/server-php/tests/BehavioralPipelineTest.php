<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use Time\Duration;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Engine\DecodedTrace;
use KeroGuard\Engine\FeatureExtractor;
use KeroGuard\Engine\RiskPipeline;
use KeroGuard\Engine\ServerContext;
use KeroGuard\Engine\Subgroup;
use KeroGuard\Engine\TraceDecoder;
use KeroGuard\Engine\TraceEvent;
use KeroGuard\Engine\TrafficClass;
use KeroGuard\Engine\Verdict;
use KeroGuard\Storage\ShadowStatsStore;

final class BehavioralPipelineTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_shadow_' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testDecodesAll17SharedEventCodecV1VectorsBitForBit(): void
    {
        $path = dirname(__DIR__, 3) . '/tests/vectors/event_codec_v1.json';
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        $doc = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($doc);

        $validVectors = $doc['valid_vectors'] ?? null;
        $negVectors = $doc['negative_vectors'] ?? null;
        self::assertIsArray($validVectors);
        self::assertIsArray($negVectors);
        self::assertCount(10, $validVectors);
        self::assertCount(7, $negVectors);

        foreach ($validVectors as $v) {
            self::assertIsArray($v);
            $id = is_string($v['id'] ?? null) ? $v['id'] : '';
            $b64 = is_string($v['expected_b64url'] ?? null) ? $v['expected_b64url'] : '';
            $flags = is_int($v['flags'] ?? null) ? $v['flags'] : -1;
            $durationMs = is_int($v['duration_ms'] ?? null) ? $v['duration_ms'] : -1;
            $eventCount = is_int($v['event_count'] ?? null) ? $v['event_count'] : -1;

            $decoded = TraceDecoder::decodeBase64Url($b64);
            self::assertNotNull($decoded, 'Failed decoding valid vector ' . $id);
            self::assertSame(($flags & 0x01) !== 0, $decoded->reducedMotion, $id);
            self::assertSame(($flags & 0x02) !== 0, $decoded->touchCapable, $id);
            self::assertSame(($flags & 0x04) !== 0, $decoded->autofillDetected, $id);
            self::assertSame($durationMs, $decoded->durationMs, $id);
            self::assertCount($eventCount, $decoded->events, $id);

            $sampleEvents = $v['events'] ?? null;
            if (is_array($sampleEvents)) {
                foreach ($sampleEvents as $idx => $expEv) {
                    self::assertIsInt($idx);
                    self::assertIsArray($expEv);
                    $actualEv = $decoded->events[$idx];
                    self::assertSame($expEv['type'], $actualEv->type, "{$id}[{$idx}].type");
                    self::assertSame($expEv['is_trusted'], $actualEv->isTrusted, "{$id}[{$idx}].isTrusted");
                    self::assertSame($expEv['pointer_type'], $actualEv->pointerType, "{$id}[{$idx}].pointerType");
                    self::assertSame($expEv['coalesced'], $actualEv->coalesced, "{$id}[{$idx}].coalesced");
                    self::assertSame($expEv['dt_ms'], $actualEv->dtMs, "{$id}[{$idx}].dtMs");
                    self::assertSame($expEv['dx_q'], $actualEv->dxQ, "{$id}[{$idx}].dxQ");
                    self::assertSame($expEv['dy_q'], $actualEv->dyQ, "{$id}[{$idx}].dyQ");
                    self::assertSame($expEv['rel_x_q8'], $actualEv->relXQ8, "{$id}[{$idx}].relXQ8");
                    self::assertSame($expEv['rel_y_q8'], $actualEv->relYQ8, "{$id}[{$idx}].relYQ8");
                }
            }
        }

        foreach ($negVectors as $nv) {
            self::assertIsArray($nv);
            $id = is_string($nv['id'] ?? null) ? $nv['id'] : '';
            $hex = is_string($nv['hex'] ?? null) ? $nv['hex'] : '';
            $bin = hex2bin($hex);
            self::assertIsString($bin);
            self::assertNull(TraceDecoder::decodeBinary($bin), 'Negative vector unexpectedly decoded: ' . $id);
        }
    }

    public function testAccessibilityKeyboardAndAutofillUsersNeverBlockAlone(): void
    {
        $pipeline = new RiskPipeline(new FeatureExtractor());
        $strictPolicy = new ActionPolicy(action: 'login', monitorMode: false);

        // Keyboard / screen reader user: no mouse moves, centered click (128, 128)
        $atTrace = new DecodedTrace(
            reducedMotion: true,
            touchCapable: false,
            autofillDetected: false,
            durationMs: 3200,
            events: [
                new TraceEvent(TraceEvent::TYPE_FOCUS, true, TraceEvent::POINTER_UNKNOWN, false, 300, 0, 0, 255, 255),
                new TraceEvent(TraceEvent::TYPE_KEYDOWN_META, true, TraceEvent::POINTER_UNKNOWN, false, 200, 0, 0, 255, 255),
                new TraceEvent(TraceEvent::TYPE_INPUT_META, true, TraceEvent::POINTER_UNKNOWN, false, 10, 0, 0, 255, 255),
                new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_UNKNOWN, false, 400, 0, 0, 128, 128),
            ],
        );

        $atRes = $pipeline->evaluate(
            new ServerContext(powValid: true, serverDurationMs: 3500, declaredPowMs: 140, trace: $atTrace, fieldCount: 2),
            $strictPolicy,
            Duration::fromMilliseconds(1),
        );
        self::assertSame(Verdict::Allow, $atRes->verdict);
        self::assertSame(TrafficClass::Human, $atRes->classification);
        self::assertSame(Subgroup::KeyboardAt, $pipeline->subgroupFor($atTrace));

        // Password manager / autofill user: instant fill with autofillDetected = true
        $afTrace = new DecodedTrace(
            reducedMotion: false,
            touchCapable: false,
            autofillDetected: true,
            durationMs: 1400,
            events: [
                new TraceEvent(TraceEvent::TYPE_CLICK, true, TraceEvent::POINTER_MOUSE, false, 1200, 0, 0, 128, 128),
            ],
        );

        $afRes = $pipeline->evaluate(
            new ServerContext(powValid: true, serverDurationMs: 1500, declaredPowMs: 110, trace: $afTrace, fieldCount: 4),
            $strictPolicy,
            Duration::fromMilliseconds(1),
        );
        self::assertSame(Verdict::Allow, $afRes->verdict);
        self::assertSame(Subgroup::Autofill, $pipeline->subgroupFor($afTrace));
    }

    public function testDetectsJsInjectionUniformCadenceAndCusumRegimeShift(): void
    {
        $pipeline = new RiskPipeline(new FeatureExtractor());
        $strictPolicy = new ActionPolicy(action: 'signup', monitorMode: false, honeypotOnHighRisk: true);

        // 1. Untrusted JS injection + uniform synthetic timer
        $botEvents = [];
        for ($i = 0; $i < 20; $i++) {
            $botEvents[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, false, TraceEvent::POINTER_MOUSE, false, 10, 3, 2, 255, 255);
        }
        $botTrace = new DecodedTrace(false, false, false, 200, $botEvents);
        $botRes = $pipeline->evaluate(
            new ServerContext(powValid: true, serverDurationMs: 200, declaredPowMs: 90, trace: $botTrace, fieldCount: 3),
            $strictPolicy,
            Duration::fromMilliseconds(1),
        );
        self::assertContains('untrusted_events', $botRes->reasons);
        self::assertContains('uniform_timer_cadence', $botRes->reasons);
        self::assertSame(TrafficClass::AutomationHeadless, $botRes->classification);
        self::assertNotSame(Verdict::Allow, $botRes->verdict);

        // 2. Human -> in-browser AI agent CUSUM regime shift (slow organic moves, then sudden high-speed burst)
        $cuaEvents = [];
        for ($i = 0; $i < 20; $i++) {
            $cuaEvents[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, true, TraceEvent::POINTER_MOUSE, ($i % 4) === 0, 16 + ($i % 5), 1 + ($i % 2), ($i % 3) - 1, 255, 255);
        }
        for ($i = 0; $i < 20; $i++) {
            $cuaEvents[] = new TraceEvent(TraceEvent::TYPE_POINTERMOVE, true, TraceEvent::POINTER_MOUSE, false, 4, 24, 18, 255, 255);
        }
        $cuaTrace = new DecodedTrace(false, false, false, 460, $cuaEvents);
        $cuaRes = $pipeline->evaluate(
            new ServerContext(powValid: true, serverDurationMs: 500, declaredPowMs: 120, honeypotFilled: true, trace: $cuaTrace),
            $strictPolicy,
            Duration::fromMilliseconds(1),
        );
        self::assertContains('cusum_regime_shift', $cuaRes->reasons);
        self::assertSame(TrafficClass::AiAgentCua, $cuaRes->classification);
    }

    public function testShadowStatsStoreRecordsAnonymousSubgroupAggregatesAndPurgesAfter30Days(): void
    {
        $stats = new ShadowStatsStore($this->tmpDir);
        $pipeline = new RiskPipeline(new FeatureExtractor());
        $monitorPolicy = new ActionPolicy(action: 'comment', monitorMode: true);

        $now = 1_800_000_000;
        $old = $now - (35 * 86_400);

        $humanRes = $pipeline->evaluate(
            new ServerContext(powValid: true, serverDurationMs: 2500, declaredPowMs: 110),
            $monitorPolicy,
            Duration::fromMilliseconds(1),
            $now,
        );
        $stats->record('kg_site_a', Subgroup::DesktopPointer, $humanRes, $now);
        $stats->record('kg_site_a', Subgroup::KeyboardAt, $humanRes, $old);

        $stats->purgeExpired($now);
        $summary = $stats->summaryForSite('kg_site_a');

        self::assertArrayHasKey('desktop_pointer', $summary['subgroups']);
        self::assertSame(1, $summary['subgroups']['desktop_pointer']['total']);
        self::assertArrayNotHasKey('keyboard_at', $summary['subgroups']);
        self::assertSame(1, $summary['reasons']['pow_ok'] ?? 0);
    }
}
