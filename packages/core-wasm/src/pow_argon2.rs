//! Memory-hard `argon2id_lite` PoW profile (RFC 9106 Argon2id v1.3, p = 1).
//!
//! Per AGENTS.md Invariant 7 and PROTOCOL_V1 §4.2:
//! - Each attempt fills fresh memory (`m` in 1024..=4096 KiB, `t = 1`, `p = 1`).
//! - Never reuses a shared lookup table across nonces.
//! - Bit-for-bit identical to PHP 8.6 `sodium_crypto_pwhash(32, $pw, $salt, $t, $m * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)`.

use crate::pow_blake2b::{blake2b_512, blake2b_into, has_leading_zero_bits};

/// Supported bounds for `argon2id_lite` memory cost in KiB (1 MiB to 4 MiB).
pub const MIN_MEMORY_KIB: u32 = 1024;
pub const MAX_MEMORY_KIB: u32 = 4096;

const SYNC_POINTS: u32 = 4;
const ARGON2_VERSION_13: u32 = 0x13;
const ARGON2_TYPE_ID: u32 = 2;

type Block = [u64; 128];

/// Validates `argon2id_lite` parameters to prevent OOM on low-end mobile devices.
pub fn validate_params(memory_kib: u32, iterations: u32, difficulty_bits: u8) -> bool {
    (MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib)
        && memory_kib.is_multiple_of(SYNC_POINTS)
        && iterations == 1
        && (1..=16).contains(&difficulty_bits)
}

#[inline(always)]
fn f_bla_mka(x: u64, y: u64) -> u64 {
    let m = (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF);
    x.wrapping_add(y).wrapping_add(m.wrapping_shl(1))
}

#[inline(always)]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = f_bla_mka(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = f_bla_mka(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = f_bla_mka(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = f_bla_mka(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

#[inline(always)]
fn blake2_round_fn(v: &mut [u64; 16]) {
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
        mut v8,
        mut v9,
        mut v10,
        mut v11,
        mut v12,
        mut v13,
        mut v14,
        mut v15,
    ] = *v;

    gb(&mut v0, &mut v4, &mut v8, &mut v12);
    gb(&mut v1, &mut v5, &mut v9, &mut v13);
    gb(&mut v2, &mut v6, &mut v10, &mut v14);
    gb(&mut v3, &mut v7, &mut v11, &mut v15);

    gb(&mut v0, &mut v5, &mut v10, &mut v15);
    gb(&mut v1, &mut v6, &mut v11, &mut v12);
    gb(&mut v2, &mut v7, &mut v8, &mut v13);
    gb(&mut v3, &mut v4, &mut v9, &mut v14);

    *v = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
}

/// Argon2 compression function `G(X, Y)` (RFC 9106 §3.5).
fn compress_block(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;

    // Apply P row-wise (8 rows of 16 u64s)
    for row in 0..8 {
        let base = row * 16;
        let mut slice = [0u64; 16];
        slice.copy_from_slice(&z[base..base + 16]);
        blake2_round_fn(&mut slice);
        z[base..base + 16].copy_from_slice(&slice);
    }

    // Apply P column-wise (8 columns of 2 u64s per row)
    for col in 0..8 {
        let mut slice = [0u64; 16];
        for row in 0..8 {
            slice[row * 2] = z[row * 16 + col * 2];
            slice[row * 2 + 1] = z[row * 16 + col * 2 + 1];
        }
        blake2_round_fn(&mut slice);
        for row in 0..8 {
            z[row * 16 + col * 2] = slice[row * 2];
            z[row * 16 + col * 2 + 1] = slice[row * 2 + 1];
        }
    }

    for i in 0..128 {
        z[i] ^= r[i];
    }
    z
}

/// Variable-length hash function `H'` (RFC 9106 §3.3).
fn h_prime(input: &[u8], out: &mut [u8]) {
    let out_len = out.len();
    let mut msg = Vec::with_capacity(4 + input.len());
    msg.extend_from_slice(&(out_len as u32).to_le_bytes());
    msg.extend_from_slice(input);

    if out_len <= 64 {
        blake2b_into(&msg, out);
        return;
    }

    let mut v = blake2b_512(&msg);
    out[..32].copy_from_slice(&v[..32]);
    let mut written = 32usize;

    while out_len - written > 64 {
        v = blake2b_512(&v);
        out[written..written + 32].copy_from_slice(&v[..32]);
        written += 32;
    }

    let rem = out_len - written;
    blake2b_into(&v, &mut out[written..written + rem]);
}

fn bytes_to_block(bytes: &[u8; 1024]) -> Block {
    let mut block = [0u64; 128];
    for (i, &chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
        block[i] = u64::from_le_bytes(chunk);
    }
    block
}

fn block_to_bytes(block: &Block) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    for (i, &word) in block.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn generate_addresses(
    pass: u32,
    lane: u32,
    slice: u32,
    mem_blocks: u32,
    passes: u32,
    counter: u64,
) -> Block {
    let zero = [0u64; 128];
    let mut input = [0u64; 128];
    input[0] = u64::from(pass);
    input[1] = u64::from(lane);
    input[2] = u64::from(slice);
    input[3] = u64::from(mem_blocks);
    input[4] = u64::from(passes);
    input[5] = u64::from(ARGON2_TYPE_ID);
    input[6] = counter;

    let first = compress_block(&zero, &input);
    compress_block(&zero, &first)
}

fn map_index(j1: u32, pass: u32, slice: u32, index: u32, seg_len: u32, lane_len: u32) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else {
            slice * seg_len + index - 1
        }
    } else {
        lane_len - seg_len + index - 1
    };

    let mut rel_pos = u64::from(j1);
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = u64::from(ref_area_size) - 1 - ((u64::from(ref_area_size) * rel_pos) >> 32);

    let start_pos = if pass != 0 && slice != SYNC_POINTS - 1 {
        (slice + 1) * seg_len
    } else {
        0
    };

    ((u64::from(start_pos) + rel_pos) % u64::from(lane_len)) as usize
}

/// Computes RFC 9106 Argon2id v1.3 (`p = 1`, 32-byte tag) with fresh memory blocks.
pub fn argon2id_hash_32(
    password: &[u8],
    salt: &[u8; 16],
    memory_kib: u32,
    iterations: u32,
) -> [u8; 32] {
    let seg_len = memory_kib / SYNC_POINTS;
    let lane_len = seg_len * SYNC_POINTS;

    // H_0 = BLAKE2b-512(p || tagLen || m || t || v || y || len(P) || P || len(S) || S || 0 || 0)
    let mut h0_in = Vec::with_capacity(40 + password.len() + 16);
    h0_in.extend_from_slice(&1u32.to_le_bytes()); // p = 1
    h0_in.extend_from_slice(&32u32.to_le_bytes()); // tagLen = 32
    h0_in.extend_from_slice(&memory_kib.to_le_bytes());
    h0_in.extend_from_slice(&iterations.to_le_bytes());
    h0_in.extend_from_slice(&ARGON2_VERSION_13.to_le_bytes());
    h0_in.extend_from_slice(&ARGON2_TYPE_ID.to_le_bytes());
    h0_in.extend_from_slice(&(password.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(password);
    h0_in.extend_from_slice(&16u32.to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // secret len = 0
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // ad len = 0

    let h0 = blake2b_512(&h0_in);

    // Fresh memory allocation per invocation (no shared table across attempts)
    let mut mem: Vec<Block> = vec![[0u64; 128]; lane_len as usize];

    let mut seed = [0u8; 72];
    seed[..64].copy_from_slice(&h0);
    let mut block_bytes = [0u8; 1024];

    // B[0] = H'(H_0 || 0 || 0)
    seed[64..68].copy_from_slice(&0u32.to_le_bytes());
    seed[68..72].copy_from_slice(&0u32.to_le_bytes());
    h_prime(&seed, &mut block_bytes);
    mem[0] = bytes_to_block(&block_bytes);

    // B[1] = H'(H_0 || 1 || 0)
    seed[64..68].copy_from_slice(&1u32.to_le_bytes());
    seed[68..72].copy_from_slice(&0u32.to_le_bytes());
    h_prime(&seed, &mut block_bytes);
    mem[1] = bytes_to_block(&block_bytes);

    for pass in 0..iterations {
        for slice in 0..SYNC_POINTS {
            let data_independent = pass == 0 && slice < 2;
            let mut addr_counter = 0u64;
            let mut addr_block = [0u64; 128];

            let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
            for index in start_idx..seg_len {
                let curr = (slice * seg_len + index) as usize;
                let prev = if curr == 0 {
                    (lane_len - 1) as usize
                } else {
                    curr - 1
                };

                let j1 = if data_independent {
                    let pos_in_addr = (index as usize) % 128;
                    if pos_in_addr == 0 || (index == start_idx && addr_counter == 0) {
                        addr_counter += 1;
                        addr_block =
                            generate_addresses(pass, 0, slice, lane_len, iterations, addr_counter);
                    }
                    (addr_block[pos_in_addr] & 0xFFFF_FFFF) as u32
                } else {
                    (mem[prev][0] & 0xFFFF_FFFF) as u32
                };

                let ref_idx = map_index(j1, pass, slice, index, seg_len, lane_len);
                let next = compress_block(&mem[prev], &mem[ref_idx]);

                if pass == 0 {
                    mem[curr] = next;
                } else {
                    for w in 0..128 {
                        mem[curr][w] ^= next[w];
                    }
                }
            }
        }
    }

    let final_bytes = block_to_bytes(&mem[(lane_len - 1) as usize]);
    let mut tag = [0u8; 32];
    h_prime(&final_bytes, &mut tag);
    tag
}

/// Builds the canonical PROTOCOL_V1 §4.2 password input: `cid || ":" || u64_le(nonce)`.
pub fn build_password(cid: &[u8], nonce: u64) -> Vec<u8> {
    let mut pw = Vec::with_capacity(cid.len() + 9);
    pw.extend_from_slice(cid);
    pw.push(b':');
    pw.extend_from_slice(&nonce.to_le_bytes());
    pw
}

/// Verifies one `argon2id_lite` PoW solution per PROTOCOL_V1 §4.2.
pub fn verify_argon2id(
    salt: &[u8; 16],
    cid: &[u8],
    memory_kib: u32,
    iterations: u32,
    nonce: u64,
    difficulty_bits: u8,
) -> bool {
    if !validate_params(memory_kib, iterations, difficulty_bits) {
        return false;
    }
    let pw = build_password(cid, nonce);
    let digest = argon2id_hash_32(&pw, salt, memory_kib, iterations);
    has_leading_zero_bits(&digest, difficulty_bits)
}

/// Solves `argon2id_lite` starting at `start_nonce`, up to `max_iters`.
pub fn solve_argon2id(
    salt: &[u8; 16],
    cid: &[u8],
    memory_kib: u32,
    iterations: u32,
    difficulty_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> Option<u64> {
    if !validate_params(memory_kib, iterations, difficulty_bits) {
        return None;
    }

    for iter in 0..max_iters {
        let nonce = start_nonce.wrapping_add(iter);
        let pw = build_password(cid, nonce);
        let digest = argon2id_hash_32(&pw, salt, memory_kib, iterations);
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
    fn validates_memory_bounds() {
        assert!(validate_params(1024, 1, 6));
        assert!(validate_params(4096, 1, 6));
        assert!(!validate_params(512, 1, 6));
        assert!(!validate_params(8192, 1, 6));
        assert!(!validate_params(2048, 2, 6));
        assert!(!validate_params(1025, 1, 6));
    }

    #[test]
    fn argon2id_matches_php86_libsodium_bit_for_bit() {
        // Exact digest produced by PHP 8.6.1:
        // sodium_crypto_pwhash(32, "abc", str_repeat("\x11", 16), 1, 1024*1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)
        let salt = [0x11u8; 16];
        let digest = argon2id_hash_32(b"abc", &salt, 1024, 1);
        assert_eq!(
            to_hex(&digest),
            "8c84f8604e4aa49167cf2df19f6f2fc757a2c6597f95c7d89a5fba7ba4014bf0"
        );
    }

    #[test]
    fn solve_and_verify_argon2id_roundtrip() {
        let salt = [0x22u8; 16];
        let cid = b"phase1_argon2_cid";
        let nonce = solve_argon2id(&salt, cid, 1024, 1, 4, 0, 256).expect("must find 4-bit nonce");
        assert!(verify_argon2id(&salt, cid, 1024, 1, nonce, 4));
    }
}
