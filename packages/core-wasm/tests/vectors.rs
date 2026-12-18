//! Cross-language deterministic vector verification for Rust `core-wasm`
//! against `tests/vectors/pow_blake2b_k16.json` and `tests/vectors/pow_argon2id_lite.json`.
//!
//! Zero external crate dependencies (keeps `Cargo.toml` 100% dependency-free).

use keroguard_core::codec::{decode_trace, encode_trace};
use keroguard_core::pow_argon2::{argon2id_hash_32, build_password, verify_argon2id};
use keroguard_core::pow_blake2b::verify_subchallenge;
use std::fs;
use std::path::PathBuf;

fn vectors_path(filename: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join(filename)
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Extracts top-level JSON objects inside a named array `"<key>": [ ... ]`.
fn split_named_objects<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle).expect("missing array key");
    let arr_start = json[start..].find('[').expect("missing [") + start + 1;
    let bytes = json.as_bytes();
    let mut objs = Vec::new();
    let mut depth = 0i32;
    let mut obj_start = None;
    let mut in_str = false;
    let mut escape = false;

    for i in arr_start..bytes.len() {
        let c = bytes[i] as char;
        if in_str {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0
                    && let Some(s) = obj_start.take()
                {
                    objs.push(&json[s..=i]);
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    objs
}

fn split_vector_objects(json: &str) -> Vec<&str> {
    split_named_objects(json, "vectors")
}

fn extract_str(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = obj.find(&pat)? + pat.len();
    let rest = obj[idx..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => out.push(esc),
                }
            }
            _ => out.push(ch),
        }
    }
    None
}

fn extract_u64(obj: &str, key: &str) -> u64 {
    let pat = format!("\"{key}\"");
    let idx = obj.find(&pat).expect("missing int key") + pat.len();
    let rest = obj[idx..]
        .trim_start()
        .strip_prefix(':')
        .expect("missing :")
        .trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().expect("valid u64")
}

fn extract_bool(obj: &str, key: &str) -> bool {
    let pat = format!("\"{key}\"");
    let idx = obj.find(&pat).expect("missing bool key") + pat.len();
    let rest = obj[idx..]
        .trim_start()
        .strip_prefix(':')
        .expect("missing :")
        .trim_start();
    rest.starts_with("true")
}

fn extract_u64_array(obj: &str, key: &str) -> Vec<u64> {
    let pat = format!("\"{key}\"");
    let idx = obj.find(&pat).expect("missing array key") + pat.len();
    let rest = obj[idx..]
        .trim_start()
        .strip_prefix(':')
        .expect("missing :")
        .trim_start();
    let inner = rest.strip_prefix('[').expect("missing [");
    let end = inner.find(']').expect("missing ]");
    let body = inner[..end].trim();
    if body.is_empty() {
        return Vec::new();
    }
    body.split(',')
        .map(|part| part.trim().parse::<u64>().expect("valid u64 element"))
        .collect()
}

#[test]
fn verifies_all_30_blake2b_k16_shared_vectors() {
    let raw = fs::read_to_string(vectors_path("pow_blake2b_k16.json"))
        .expect("pow_blake2b_k16.json must exist");
    let objs = split_vector_objects(&raw);
    assert_eq!(objs.len(), 30, "expected 30 blake2b vectors");

    for obj in objs {
        let id = extract_str(obj, "id").expect("id");
        let salt_hex = extract_str(obj, "salt").expect("salt");
        let cid = extract_str(obj, "cid").expect("cid");
        let k = extract_u64(obj, "k") as usize;
        let d = extract_u64(obj, "d") as u8;
        let solutions = extract_u64_array(obj, "solutions");
        let expected_valid = extract_bool(obj, "expected_valid");

        let actual_valid = match hex_decode(&salt_hex) {
            Some(salt_vec)
                if salt_vec.len() == 16 && !cid.is_empty() && d >= 1 && solutions.len() == k =>
            {
                let mut salt = [0u8; 16];
                salt.copy_from_slice(&salt_vec);
                solutions.iter().enumerate().all(|(i, &nonce)| {
                    verify_subchallenge(&salt, cid.as_bytes(), i as u16, nonce, d)
                })
            }
            _ => false,
        };

        assert_eq!(
            actual_valid, expected_valid,
            "blake2b_k16 vector mismatch for {id}"
        );
    }
}

#[test]
fn verifies_all_13_argon2id_lite_shared_vectors() {
    let raw = fs::read_to_string(vectors_path("pow_argon2id_lite.json"))
        .expect("pow_argon2id_lite.json must exist");
    let objs = split_vector_objects(&raw);
    assert_eq!(objs.len(), 13, "expected 13 argon2id vectors");

    for obj in objs {
        let id = extract_str(obj, "id").expect("id");
        let salt_hex = extract_str(obj, "salt").expect("salt");
        let cid = extract_str(obj, "cid").expect("cid");
        let m_kib = extract_u64(obj, "m_kib") as u32;
        let t = extract_u64(obj, "t") as u32;
        let d = extract_u64(obj, "d") as u8;
        let nonce = extract_u64(obj, "nonce");
        let expected_hash = extract_str(obj, "expected_hash_hex");
        let expected_valid = extract_bool(obj, "expected_valid");

        let salt_vec = hex_decode(&salt_hex).expect("valid hex salt");
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let actual_valid = verify_argon2id(&salt, cid.as_bytes(), m_kib, t, nonce, d);
        assert_eq!(
            actual_valid, expected_valid,
            "argon2id_lite validity mismatch for {id}"
        );

        if let Some(exp_hex) = expected_hash {
            let pw = build_password(cid.as_bytes(), nonce);
            let digest = argon2id_hash_32(&pw, &salt, m_kib, t);
            assert_eq!(
                hex_encode(&digest),
                exp_hex,
                "argon2id_lite digest mismatch for {id}"
            );
        }
    }
}

#[test]
fn verifies_all_17_event_codec_v1_shared_vectors() {
    let raw = fs::read_to_string(vectors_path("event_codec_v1.json"))
        .expect("event_codec_v1.json must exist");

    let valid_objs = split_named_objects(&raw, "valid_vectors");
    assert_eq!(valid_objs.len(), 10, "expected 10 valid codec vectors");
    for obj in valid_objs {
        let id = extract_str(obj, "id").expect("id");
        let exp_flags = extract_u64(obj, "flags") as u8;
        let exp_dur = extract_u64(obj, "duration_ms") as u32;
        let exp_count = extract_u64(obj, "event_count") as usize;
        let exp_hex = extract_str(obj, "expected_hex").expect("expected_hex");
        let bytes = hex_decode(&exp_hex).expect("valid hex");

        let decoded = decode_trace(&bytes).unwrap_or_else(|| panic!("decode failed for {id}"));
        assert_eq!(decoded.flags, exp_flags, "flags mismatch for {id}");
        assert_eq!(decoded.duration_ms, exp_dur, "duration mismatch for {id}");
        assert_eq!(decoded.events.len(), exp_count, "count mismatch for {id}");

        let reencoded = encode_trace(&decoded).expect("reencode");
        assert_eq!(reencoded, bytes, "roundtrip bytes mismatch for {id}");
    }

    let neg_objs = split_named_objects(&raw, "negative_vectors");
    assert_eq!(neg_objs.len(), 7, "expected 7 negative codec vectors");
    for obj in neg_objs {
        let id = extract_str(obj, "id").expect("id");
        let hex = extract_str(obj, "hex").expect("hex");
        let bytes = hex_decode(&hex).expect("valid hex");
        assert!(
            decode_trace(&bytes).is_none(),
            "negative vector {id} unexpectedly decoded"
        );
    }
}
