<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

use InvalidArgumentException;
use KeroGuard\Crypto\Base64Url;
use KeroGuard\Protocol;

/**
 * High-speed server-side delta+varint trace decoder per PROTOCOL_V1 §5.
 * Matches `packages/core-wasm/src/codec.rs` bit-for-bit.
 *
 * Uses inline 1-byte ULEB128 and ZigZag fast paths to stay well under the
 * 2 ms p95 PHP 8.6 budget for 400-event traces.
 */
final class TraceDecoder
{
    private const int CODEC_VERSION_V1 = 0x01;
    private const int MAX_EVENT_TYPE = 9;

    public static function decodeBase64Url(string $encoded): ?DecodedTrace
    {
        if ($encoded === '' || strlen($encoded) > 12_000) {
            return null;
        }
        try {
            $binary = Base64Url::decode($encoded);
        } catch (InvalidArgumentException) {
            return null;
        }
        return self::decodeBinary($binary);
    }

    public static function decodeBinary(string $bytes): ?DecodedTrace
    {
        $len = strlen($bytes);
        if ($len < 4) {
            return null;
        }
        if (ord($bytes[0]) !== self::CODEC_VERSION_V1) {
            return null;
        }

        $flags = ord($bytes[1]);
        if (($flags & ~0x07) !== 0) {
            return null;
        }

        $pos = 2;
        $eventCount = self::readUleb128($bytes, $len, $pos);
        if ($eventCount === null || $eventCount > Protocol::MAX_TRACE_EVENTS) {
            return null;
        }

        $durationMs = self::readUleb128($bytes, $len, $pos);
        if ($durationMs === null) {
            return null;
        }

        $events = [];
        for ($i = 0; $i < $eventCount; $i++) {
            if ($pos >= $len) {
                return null;
            }
            $typeFlags = ord($bytes[$pos++]);
            $type = $typeFlags & 0x0F;
            if ($type > self::MAX_EVENT_TYPE) {
                return null;
            }

            // Fast path: 1-byte ULEB128 for dt_ms
            if ($pos >= $len) {
                return null;
            }
            $b = ord($bytes[$pos]);
            if ($b < 0x80) {
                $dtMs = $b;
                $pos++;
            } else {
                $dtMs = self::readUleb128($bytes, $len, $pos);
                if ($dtMs === null) {
                    return null;
                }
            }

            // Fast path: 1-byte ULEB128 for dx_q
            if ($pos >= $len) {
                return null;
            }
            $b = ord($bytes[$pos]);
            if ($b < 0x80) {
                $dxU = $b;
                $pos++;
            } else {
                $dxU = self::readUleb128($bytes, $len, $pos);
                if ($dxU === null) {
                    return null;
                }
            }

            // Fast path: 1-byte ULEB128 for dy_q
            if ($pos >= $len) {
                return null;
            }
            $b = ord($bytes[$pos]);
            if ($b < 0x80) {
                $dyU = $b;
                $pos++;
            } else {
                $dyU = self::readUleb128($bytes, $len, $pos);
                if ($dyU === null) {
                    return null;
                }
            }

            if ($pos + 2 > $len) {
                return null;
            }
            $relX = ord($bytes[$pos]);
            $relY = ord($bytes[$pos + 1]);
            $pos += 2;

            // Inline 32-bit ZigZag decode with 64-bit sign extension
            $dx = (($dxU & 0xFFFF_FFFF) >> 1) ^ -($dxU & 1);
            if (($dx & 0x8000_0000) !== 0) {
                $dx |= ~0xFFFF_FFFF;
            }
            $dy = (($dyU & 0xFFFF_FFFF) >> 1) ^ -($dyU & 1);
            if (($dy & 0x8000_0000) !== 0) {
                $dy |= ~0xFFFF_FFFF;
            }

            $events[] = new TraceEvent(
                type: $type,
                isTrusted: ($typeFlags & 0x10) !== 0,
                pointerType: ($typeFlags >> 5) & 0x03,
                coalesced: ($typeFlags & 0x80) !== 0,
                dtMs: $dtMs,
                dxQ: $dx,
                dyQ: $dy,
                relXQ8: $relX,
                relYQ8: $relY,
            );
        }

        if ($pos !== $len) {
            return null;
        }

        return new DecodedTrace(
            reducedMotion: ($flags & 0x01) !== 0,
            touchCapable: ($flags & 0x02) !== 0,
            autofillDetected: ($flags & 0x04) !== 0,
            durationMs: $durationMs,
            events: $events,
        );
    }

    private static function readUleb128(string $bytes, int $len, int &$pos): ?int
    {
        $result = 0;
        $shift = 0;

        for ($step = 0; $step < 5; $step++) {
            if ($pos >= $len) {
                return null;
            }
            $byte = ord($bytes[$pos++]);
            $low = $byte & 0x7F;
            if ($shift === 28 && $low > 0x0F) {
                return null;
            }
            $result |= ($low << $shift);
            if (($byte & 0x80) === 0) {
                return $result;
            }
            $shift += 7;
        }

        return null;
    }

    public static function zigzagDecode(int $u): int
    {
        $unsigned = $u & 0xFFFF_FFFF;
        $decoded = ($unsigned >> 1) ^ -($unsigned & 1);
        if (($decoded & 0x8000_0000) !== 0) {
            return $decoded | ~0xFFFF_FFFF;
        }
        return $decoded;
    }
}
