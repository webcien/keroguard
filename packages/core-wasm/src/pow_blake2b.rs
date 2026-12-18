//! Minimal, zero-dependency BLAKE2b (RFC 7693) and `blake2b_k16` PoW primitives.
//!
//! Kept compact and dependency-free to stay well below the <= 20 KB Brotli WASM budget
//! while guaranteeing bit-for-bit parity with PHP 8.6 `sodium_crypto_generichash($msg, '', 32)`.

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, &chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        m[i] = u64::from_le_bytes(chunk);
    }

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }

    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Computes unkeyed BLAKE2b with arbitrary output length `1..=64` bytes into `out`.
pub fn blake2b_into(input: &[u8], out: &mut [u8]) {
    let out_len = out.len();
    debug_assert!((1..=64).contains(&out_len));

    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ (out_len as u64);

    let mut offset = 0usize;
    let mut t = 0u128;

    while input.len().saturating_sub(offset) > 128 {
        let mut block = [0u8; 128];
        block.copy_from_slice(&input[offset..offset + 128]);
        t += 128;
        compress(&mut h, &block, t, false);
        offset += 128;
    }

    let rem = input.len() - offset;
    let mut last_block = [0u8; 128];
    last_block[..rem].copy_from_slice(&input[offset..]);
    t += rem as u128;
    compress(&mut h, &last_block, t, true);

    let mut full = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        full[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out.copy_from_slice(&full[..out_len]);
}

/// Computes unkeyed BLAKE2b-256 (32-byte digest).
pub fn blake2b_256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    blake2b_into(input, &mut out);
    out
}

/// Computes unkeyed BLAKE2b-512 (64-byte digest).
pub fn blake2b_512(input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    blake2b_into(input, &mut out);
    out
}

/// Checks whether a 32-byte digest starts with at least `difficulty_bits` leading zero bits.
pub fn has_leading_zero_bits(digest: &[u8; 32], difficulty_bits: u8) -> bool {
    if difficulty_bits == 0 {
        return true;
    }

    let full_bytes = (difficulty_bits / 8) as usize;
    let rem_bits = difficulty_bits % 8;

    for &b in &digest[..full_bytes] {
        if b != 0 {
            return false;
        }
    }

    if rem_bits > 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (digest[full_bytes] & mask) != 0 {
            return false;
        }
    }

    true
}

/// Verifies one `blake2b_k16` sub-challenge per PROTOCOL_V1 §4.1.
/// Input format: `salt (16B) || cid || u16_le(sub_index) || u64_le(nonce)`.
pub fn verify_subchallenge(
    salt: &[u8; 16],
    cid: &[u8],
    sub_index: u16,
    nonce: u64,
    difficulty_bits: u8,
) -> bool {
    let mut buf = Vec::with_capacity(16 + cid.len() + 10);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(cid);
    buf.extend_from_slice(&sub_index.to_le_bytes());
    buf.extend_from_slice(&nonce.to_le_bytes());

    let digest = blake2b_256(&buf);
    has_leading_zero_bits(&digest, difficulty_bits)
}

/// Solves one `blake2b_k16` sub-challenge starting at `start_nonce`, up to `max_iters`.
pub fn solve_subchallenge(
    salt: &[u8; 16],
    cid: &[u8],
    sub_index: u16,
    difficulty_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> Option<u64> {
    let prefix_len = 16 + cid.len() + 2;
    let mut buf = vec![0u8; prefix_len + 8];
    buf[..16].copy_from_slice(salt);
    buf[16..16 + cid.len()].copy_from_slice(cid);
    buf[16 + cid.len()..prefix_len].copy_from_slice(&sub_index.to_le_bytes());

    for iter in 0..max_iters {
        let nonce = start_nonce.wrapping_add(iter);
        buf[prefix_len..].copy_from_slice(&nonce.to_le_bytes());
        let digest = blake2b_256(&buf);
        if has_leading_zero_bits(&digest, difficulty_bits) {
            return Some(nonce);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn blake2b_256_matches_known_vectors() {
        assert_eq!(
            to_hex(&blake2b_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            to_hex(&blake2b_256(b"abc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn solve_and_verify_subchallenge_roundtrip() {
        let salt = [0x11u8; 16];
        let cid = b"test_cid_phase0";
        let nonce =
            solve_subchallenge(&salt, cid, 0, 8, 0, 100_000).expect("must find 8-bit nonce");
        assert!(verify_subchallenge(&salt, cid, 0, nonce, 8));
        assert!(!verify_subchallenge(&salt, cid, 1, nonce, 8));
    }
}
