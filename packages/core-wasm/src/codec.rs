//! Delta + Varint binary event trace codec (`PROTOCOL_V1 §5`).
//!
//! Privacy invariant (AGENTS.md Invariant 2 & 9):
//! - NO fields exist for `event.key`, `event.code`, typed characters, or absolute screen coordinates.
//! - Encodes only quantized relative deltas (`dt_ms`, `dx_q`, `dy_q`), event type/flags, and normalized
//!   target bounding-box coordinates (`rel_x_q8`, `rel_y_q8`).

pub const CODEC_VERSION_V1: u8 = 0x01;
pub const MAX_EVENTS: usize = 512;
pub const MAX_EVENT_TYPE: u8 = 9;
pub const FFI_RECORD_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceEvent {
    /// bits 0..=3: event type (0..=9)
    /// bit 4: isTrusted
    /// bits 5..=6: pointerType (0=unknown/key, 1=mouse, 2=touch, 3=pen)
    /// bit 7: coalesced
    pub type_flags: u8,
    pub dt_ms: u32,
    pub dx_q: i32,
    pub dy_q: i32,
    pub rel_x_q8: u8,
    pub rel_y_q8: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracePayload {
    /// bit 0: reduced_motion, bit 1: touch_capable, bit 2: autofill_detected
    pub flags: u8,
    pub duration_ms: u32,
    pub events: Vec<TraceEvent>,
}

/// Encodes an unsigned 32-bit integer as ULEB128 into `out`.
pub fn encode_uleb128(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decodes an unsigned 32-bit ULEB128 integer from `input`, returning `(value, bytes_read)`.
pub fn decode_uleb128(input: &[u8]) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for (idx, &byte) in input.iter().enumerate() {
        if idx >= 5 {
            return None;
        }
        let low = (byte & 0x7F) as u32;
        if shift == 28 && low > 0x0F {
            return None;
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Some((result, idx + 1));
        }
        shift += 7;
    }
    None
}

/// ZigZag encodes a signed 32-bit integer to unsigned 32-bit.
#[inline]
pub const fn zigzag_encode(n: i32) -> u32 {
    ((n << 1) ^ (n >> 31)) as u32
}

/// ZigZag decodes an unsigned 32-bit integer to signed 32-bit.
#[inline]
pub const fn zigzag_decode(u: u32) -> i32 {
    ((u >> 1) as i32) ^ -((u & 1) as i32)
}

/// Encodes a `TracePayload` into `PROTOCOL_V1 §5` binary format.
/// Returns `None` if `events.len() > MAX_EVENTS` or any event type exceeds `MAX_EVENT_TYPE`.
pub fn encode_trace(payload: &TracePayload) -> Option<Vec<u8>> {
    if payload.events.len() > MAX_EVENTS {
        return None;
    }

    // Reserve ~7 bytes per event + 8-byte header
    let mut out = Vec::with_capacity(8 + payload.events.len() * 7);
    out.push(CODEC_VERSION_V1);
    out.push(payload.flags & 0x07);
    encode_uleb128(payload.events.len() as u32, &mut out);
    encode_uleb128(payload.duration_ms, &mut out);

    for ev in &payload.events {
        if (ev.type_flags & 0x0F) > MAX_EVENT_TYPE {
            return None;
        }
        out.push(ev.type_flags);
        encode_uleb128(ev.dt_ms, &mut out);
        encode_uleb128(zigzag_encode(ev.dx_q), &mut out);
        encode_uleb128(zigzag_encode(ev.dy_q), &mut out);
        out.push(ev.rel_x_q8);
        out.push(ev.rel_y_q8);
    }

    Some(out)
}

/// Decodes a `PROTOCOL_V1 §5` binary trace, rejecting malformed, truncated, or trailing bytes.
pub fn decode_trace(input: &[u8]) -> Option<TracePayload> {
    if input.len() < 4 || input[0] != CODEC_VERSION_V1 {
        return None;
    }
    let flags = input[1];
    if (flags & !0x07) != 0 {
        return None;
    }

    let mut pos = 2usize;
    let (event_count, n1) = decode_uleb128(&input[pos..])?;
    pos += n1;
    let count = event_count as usize;
    if count > MAX_EVENTS {
        return None;
    }

    let (duration_ms, n2) = decode_uleb128(&input[pos..])?;
    pos += n2;

    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= input.len() {
            return None;
        }
        let type_flags = input[pos];
        pos += 1;
        if (type_flags & 0x0F) > MAX_EVENT_TYPE {
            return None;
        }

        let (dt_ms, ndt) = decode_uleb128(&input[pos..])?;
        pos += ndt;
        let (dx_u, ndx) = decode_uleb128(&input[pos..])?;
        pos += ndx;
        let (dy_u, ndy) = decode_uleb128(&input[pos..])?;
        pos += ndy;

        if pos + 2 > input.len() {
            return None;
        }
        let rel_x_q8 = input[pos];
        let rel_y_q8 = input[pos + 1];
        pos += 2;

        events.push(TraceEvent {
            type_flags,
            dt_ms,
            dx_q: zigzag_decode(dx_u),
            dy_q: zigzag_decode(dy_u),
            rel_x_q8,
            rel_y_q8,
        });
    }

    if pos != input.len() {
        return None;
    }

    Some(TracePayload {
        flags,
        duration_ms,
        events,
    })
}

/// Decodes packed 16-byte FFI event records and encodes them into `PROTOCOL_V1 §5` bytes.
pub fn encode_packed_records(flags: u8, duration_ms: u32, raw_records: &[u8]) -> Option<Vec<u8>> {
    if !raw_records.len().is_multiple_of(FFI_RECORD_BYTES) {
        return None;
    }
    let count = raw_records.len() / FFI_RECORD_BYTES;
    if count > MAX_EVENTS {
        return None;
    }

    let mut events = Vec::with_capacity(count);
    for rec in raw_records.as_chunks::<FFI_RECORD_BYTES>().0 {
        events.push(TraceEvent {
            type_flags: rec[0],
            rel_x_q8: rec[1],
            rel_y_q8: rec[2],
            dt_ms: u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]),
            dx_q: i32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]),
            dy_q: i32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]),
        });
    }

    encode_trace(&TracePayload {
        flags,
        duration_ms,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb128_roundtrip_boundaries() {
        for val in [0u32, 1, 127, 128, 255, 16383, 16384, 65535, u32::MAX] {
            let mut buf = Vec::new();
            encode_uleb128(val, &mut buf);
            let (decoded, used) = decode_uleb128(&buf).expect("valid varint");
            assert_eq!(decoded, val);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn zigzag_roundtrip_boundaries() {
        for val in [
            0i32,
            -1,
            1,
            -2,
            2,
            -128,
            127,
            -32768,
            32767,
            i32::MIN,
            i32::MAX,
        ] {
            assert_eq!(zigzag_decode(zigzag_encode(val)), val);
        }
    }

    #[test]
    fn trace_400_events_fits_within_1_to_3_kb_budget() {
        let mut events = Vec::with_capacity(400);
        for i in 0..400u32 {
            events.push(TraceEvent {
                type_flags: 0x30, // pointermove (0) + isTrusted (0x10) + mouse (0x20)
                dt_ms: 16 + (i % 4),
                dx_q: ((i % 11) as i32) - 5,
                dy_q: ((i % 7) as i32) - 3,
                rel_x_q8: 255,
                rel_y_q8: 255,
            });
        }
        let payload = TracePayload {
            flags: 0,
            duration_ms: 6800,
            events,
        };
        let encoded = encode_trace(&payload).expect("valid 400-event trace");
        assert!(
            encoded.len() >= 1000 && encoded.len() <= 3072,
            "400-event trace size {} B outside 1-3 KB target",
            encoded.len()
        );
        let decoded = decode_trace(&encoded).expect("roundtrip decode");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn rejects_over_512_events_and_truncated_buffers() {
        let too_many = TracePayload {
            flags: 0,
            duration_ms: 100,
            events: vec![
                TraceEvent {
                    type_flags: 0x10,
                    dt_ms: 1,
                    dx_q: 0,
                    dy_q: 0,
                    rel_x_q8: 255,
                    rel_y_q8: 255,
                };
                MAX_EVENTS + 1
            ],
        };
        assert!(encode_trace(&too_many).is_none());
        assert!(decode_trace(&[0x01, 0x00, 0x01]).is_none());
        assert!(decode_trace(&[0x02, 0x00, 0x00, 0x00]).is_none());
    }
}
