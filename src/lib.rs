pub mod bitstring;
pub mod temporal;

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as FipsVerifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

pub use bitstring::{
    encode_bitstring_status_internal, verify_bitstring_status_internal,
    BITSTRING_MAX_DECOMPRESSED_BYTES, BITSTRING_MIN_BITS,
};
pub use temporal::{parse_iso8601_utc_nanos, validate_temporal_fields};

const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const WEIGHTS: &[usize] = &[3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

pub const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];
pub const MLDSA65_MULTICODEC_PREFIX: [u8; 2] = [0xae, 0x24];

pub const VC_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
pub const OB_V3_CONTEXT: &str = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json";

pub const SPEC_PROFILE_V2: &str = "w3c-di-v2-6std";
pub const SPEC_PROFILE_LEGACY_V1: &str = "kawsay-jcs-v1-legacy";
pub const SPEC_PROFILE_UNVERIFIED: &str = "unverified";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridVcVerificationResult {
    pub verified: bool,
    pub ed25519_valid: bool,
    pub mldsa65_valid: bool,
    pub canonical_hash: String,
    pub domain_type: String,
    pub spec_profile: String,
    pub errors: Vec<String>,
}

/// Extended internal verification result carrying resolved verificationMethod IDs
/// so host engines and downstream callers can inspect resolved key identifiers without duplicating cryptographic logic.
#[derive(Debug, Clone)]
pub struct HybridVcVerificationDetailed {
    pub result: HybridVcVerificationResult,
    pub ed25519_key_id: String,
    pub mldsa65_key_id: String,
}

#[wasm_bindgen]
pub fn kamayuq_version() -> String {
    concat!(
        "kamayuq-verifier-v",
        env!("CARGO_PKG_VERSION"),
        " (6-Standard W3C DI v2 Hybrid Ed25519 + ML-DSA-65)"
    )
    .to_string()
}

/// Inspect credential code to determine its polymorphic credential type.
/// Checks explicit prefixes (`KWS-`, `KMY-EDU`, `KMY-PKR`, `KMY-TTL`, `KMY-MEM`)
/// strictly BEFORE substring fallbacks so e.g. `KWS-2026-PKR2-...` is ALWAYS `EDU`.
#[wasm_bindgen]
pub fn inspect_credential_prefix(code: &str) -> String {
    let clean = code.trim().to_uppercase();
    if clean.starts_with("KWS-") || clean.starts_with("KMY-EDU") {
        "EDU".to_string()
    } else if clean.starts_with("KMY-PKR") {
        "PUKARA".to_string()
    } else if clean.starts_with("KMY-TTL") {
        "TITLE".to_string()
    } else if clean.starts_with("KMY-MEM") {
        "MEMBERSHIP".to_string()
    } else if clean.contains("EDU") {
        "EDU".to_string()
    } else if clean.contains("PKR") {
        "PUKARA".to_string()
    } else if clean.contains("TTL") || clean.contains("TITLE") {
        "TITLE".to_string()
    } else if clean.contains("MEM") {
        "MEMBERSHIP".to_string()
    } else {
        "UNKNOWN".to_string()
    }
}

/// Validates Crockford Base32 checksum for `KWS-YYYY-XXXX-XXXX` and `KMY-[DOM]-XXXX-XXXX`.
///
/// Enforces:
/// - Exact 4 ASCII digits for `KWS` year
/// - 3–4 ASCII uppercase letters for `KMY` domain
/// - Strict Crockford Base32 alphabet (`A-H, J-N, P-Z, 2-9`) on both `c1` and `c2`
/// - Legacy 3-segment short serials (`KMY-[DOM]-NNNN`) are disabled by default and gated behind Cargo feature `kawsay-legacy-seeds`.
#[wasm_bindgen]
pub fn validate_serial_checksum(code: &str) -> bool {
    let clean = code.trim().to_uppercase();

    #[cfg(feature = "kawsay-legacy-seeds")]
    {
        let legacy_parts: Vec<&str> = clean.split('-').collect();
        if legacy_parts.len() == 3
            && legacy_parts[0] == "KMY"
            && matches!(legacy_parts[1], "EDU" | "PKR" | "TTL" | "MEM")
            && legacy_parts[2].len() == 4
            && legacy_parts[2].bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }

    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() != 4 {
        return false;
    }

    let prefix = parts[0];
    let middle = parts[1];
    let c1 = parts[2];
    let c2 = parts[3];

    if c1.len() != 4
        || c2.len() != 4
        || !c1.bytes().all(|b| ALPHABET.contains(&b))
        || !c2.bytes().all(|b| ALPHABET.contains(&b))
    {
        return false;
    }

    let valid_middle = match prefix {
        "KWS" => middle.len() == 4 && middle.bytes().all(|b| b.is_ascii_digit()),
        "KMY" => (3..=4).contains(&middle.len()) && middle.bytes().all(|b| b.is_ascii_uppercase()),
        _ => false,
    };

    if !valid_middle {
        return false;
    }

    let payload_str = format!("{}{}{}", middle, c1, &c2[..3]);
    let expected_chk = compute_checksum_char(&payload_str);
    c2.as_bytes()[3] == expected_chk as u8
}

fn compute_checksum_char(payload: &str) -> char {
    let mut total = 0usize;
    for (idx, ch) in payload.chars().enumerate() {
        let val = if let Some(pos) = ALPHABET.iter().position(|&b| b as char == ch) {
            pos
        } else {
            (ch as usize) % 32
        };
        let weight = WEIGHTS[idx % WEIGHTS.len()];
        total += val * weight;
    }
    ALPHABET[total % 32] as char
}

/// Compute SHA-256 hash in lowercase hexadecimal format.
#[wasm_bindgen]
pub fn compute_sha256_hex(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Pure-Rust RFC 8785 JCS canonicalization of a VC JSON document string
/// (strips top-level `"proof"` and `"canonicalHash"` if root is a JSON object).
pub fn canonicalize_payload_internal(json_str: &str) -> Result<String, String> {
    let mut val: Value =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid JSON: {}", e))?;
    if let Value::Object(ref mut map) = val {
        map.remove("proof");
        map.remove("canonicalHash");
    }
    serde_json_canonicalizer::to_string(&val)
        .map_err(|e| format!("JCS canonicalization failed: {}", e))
}

/// Strict RFC 8785 JSON Canonicalization Scheme (JCS) WASM entry point.
/// Throws a JS Error (`Err(JsValue)`) on invalid JSON or canonicalization failure.
#[wasm_bindgen]
pub fn canonicalize_payload(json_str: &str) -> Result<String, JsValue> {
    canonicalize_payload_internal(json_str).map_err(|e| JsValue::from_str(&e))
}

/// Pure-Rust W3C Bitstring Status List v1.0 verification WASM entry point.
/// Returns `Ok(true)` if the bit at `index` is set (e.g., revoked), `Ok(false)` if active.
#[wasm_bindgen]
pub fn verify_bitstring_status(encoded_list_b64url: &str, index: u32) -> Result<bool, JsValue> {
    verify_bitstring_status_internal(encoded_list_b64url, index).map_err(|e| JsValue::from_str(&e))
}

/// Pure-Rust W3C Bitstring Status List v1.0 encoder WASM entry point.
/// Produces `'u'`-prefixed multibase Base64URL gzipped bitstring (>= 131,072 bits).
#[wasm_bindgen]
pub fn encode_bitstring_status(flagged_indices: &[u32], min_bits: u32) -> Result<String, JsValue> {
    encode_bitstring_status_internal(flagged_indices, min_bits).map_err(|e| JsValue::from_str(&e))
}

/// Strict hexadecimal decoder (NO silent fallback to multibase).
pub fn decode_hex_strict(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty hex string".to_string());
    }
    if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid strict hexadecimal encoding".to_string());
    }
    hex::decode(trimmed).map_err(|e| format!("Hex decoding error: {}", e))
}

/// Strict multibase decoder (NO silent fallback to raw hex).
pub fn decode_multibase_strict(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty multibase string".to_string());
    }
    multibase::decode(trimmed)
        .map(|(_, bytes)| bytes)
        .map_err(|e| format!("Multibase decoding error: {}", e))
}

/// Parse Ed25519 `VerifyingKey` from W3C Multikey `publicKeyMultibase`.
/// Accepts ONLY 34 bytes prefixed with `[0xed, 0x01]` and rejects weak/small-order keys.
pub fn extract_ed25519_key_from_multibase(multibase_str: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_multibase_strict(multibase_str)?;
    if bytes.len() != 34 || bytes[0..2] != ED25519_MULTICODEC_PREFIX {
        return Err(format!(
            "Invalid Ed25519 Multikey: expected 34 bytes with [0xed, 0x01] prefix, got {} bytes",
            bytes.len()
        ));
    }
    let raw_32: [u8; 32] = bytes[2..34]
        .try_into()
        .map_err(|_| "Invalid Ed25519 key slice length".to_string())?;
    parse_ed25519_verifying_key(&raw_32)
}

/// Parse Ed25519 `VerifyingKey` from raw 32-byte `publicKeyHex`.
/// Rejects weak/small-order keys.
pub fn extract_ed25519_key_from_hex(hex_str: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex_strict(hex_str)?;
    let raw_32: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        format!(
            "Invalid Ed25519 publicKeyHex length: expected 32 bytes, got {}",
            v.len()
        )
    })?;
    parse_ed25519_verifying_key(&raw_32)
}

fn parse_ed25519_verifying_key(raw_32: &[u8; 32]) -> Result<VerifyingKey, String> {
    let vk = VerifyingKey::from_bytes(raw_32)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {}", e))?;
    if vk.is_weak() {
        return Err("Weak Ed25519 public key (small-order point) rejected".to_string());
    }
    Ok(vk)
}

/// Parse ML-DSA-65 `PublicKey` (NIST FIPS 204) from W3C Multikey `publicKeyMultibase`.
/// Accepts ONLY:
/// - Exact 1954 bytes starting with W3C multicodec varint `[0xae, 0x24]`, OR
/// - Exact 1952 raw bytes (raw FIPS 204 public key compatibility).
///
/// Blind suffix slicing is strictly prohibited.
pub fn extract_mldsa65_key_from_multibase(
    multibase_str: &str,
) -> Result<ml_dsa_65::PublicKey, String> {
    let bytes = decode_multibase_strict(multibase_str)?;
    parse_mldsa65_public_key_bytes(&bytes)
}

/// Parse ML-DSA-65 `PublicKey` from strict hexadecimal encoding.
pub fn extract_mldsa65_key_from_hex(hex_str: &str) -> Result<ml_dsa_65::PublicKey, String> {
    let bytes = decode_hex_strict(hex_str)?;
    parse_mldsa65_public_key_bytes(&bytes)
}

fn parse_mldsa65_public_key_bytes(bytes: &[u8]) -> Result<ml_dsa_65::PublicKey, String> {
    let raw_1952: [u8; 1952] = if bytes.len() == 1954 {
        if bytes[0..2] != MLDSA65_MULTICODEC_PREFIX {
            return Err(format!(
                "Invalid ML-DSA-65 multicodec prefix: expected [0xae, 0x24], got [0x{:02x}, 0x{:02x}]",
                bytes[0], bytes[1]
            ));
        }
        bytes[2..1954]
            .try_into()
            .map_err(|_| "Invalid ML-DSA-65 key slice length".to_string())?
    } else if bytes.len() == 1952 {
        bytes
            .try_into()
            .map_err(|_| "Invalid ML-DSA-65 key slice length".to_string())?
    } else {
        return Err(format!(
            "Invalid ML-DSA-65 public key length: expected 1954 (prefixed [0xae, 0x24]) or 1952 (raw), got {}",
            bytes.len()
        ));
    };

    ml_dsa_65::PublicKey::try_from_bytes(raw_1952)
        .map_err(|e| format!("Failed to parse ML-DSA-65 public key: {}", e))
}

fn extract_ed25519_key_from_vm(vm: &Value) -> Result<VerifyingKey, String> {
    if let Some(mb) = vm.get("publicKeyMultibase").and_then(|v| v.as_str()) {
        extract_ed25519_key_from_multibase(mb)
    } else if let Some(hex_str) = vm.get("publicKeyHex").and_then(|v| v.as_str()) {
        extract_ed25519_key_from_hex(hex_str)
    } else {
        Err("Ed25519 verificationMethod missing 'publicKeyMultibase' or 'publicKeyHex'".to_string())
    }
}

fn extract_mldsa65_key_from_vm(vm: &Value) -> Result<ml_dsa_65::PublicKey, String> {
    if let Some(mb) = vm.get("publicKeyMultibase").and_then(|v| v.as_str()) {
        extract_mldsa65_key_from_multibase(mb)
    } else if let Some(hex_str) = vm.get("publicKeyHex").and_then(|v| v.as_str()) {
        extract_mldsa65_key_from_hex(hex_str)
    } else {
        Err(
            "ML-DSA-65 verificationMethod missing 'publicKeyMultibase' or 'publicKeyHex'"
                .to_string(),
        )
    }
}

/// Canonicalize an unsecured VC JSON object (removes top-level `"proof"` and `"canonicalHash"`).
/// Returns `(canonical_jcs_bytes, doc_sha256_raw_32b, canonical_hash_hex)`.
pub fn canonicalize_unsecured_vc(doc: &Value) -> Result<(Vec<u8>, [u8; 32], String), String> {
    let mut clean_doc = doc.clone();
    if let Value::Object(ref mut map) = clean_doc {
        map.remove("proof");
        map.remove("canonicalHash");
    } else {
        return Err("Credential document must be a JSON object".to_string());
    }

    let canonical_bytes = serde_json_canonicalizer::to_vec(&clean_doc)
        .map_err(|e| format!("JCS canonicalization failed: {}", e))?;
    let digest = Sha256::digest(&canonical_bytes);
    let mut doc_hash = [0u8; 32];
    doc_hash.copy_from_slice(&digest);
    let canonical_hash = hex::encode(doc_hash);
    Ok((canonical_bytes, doc_hash, canonical_hash))
}

/// Compute W3C Data Integrity v2 `hash_data = SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))` (64 bytes).
/// `proofOptions` is the single proof object cloned with `"proofValue"` removed.
pub fn compute_di_v2_hash_data(doc_hash: &[u8; 32], proof_obj: &Value) -> Result<[u8; 64], String> {
    let mut proof_opts = proof_obj.clone();
    match proof_opts {
        Value::Object(ref mut map) => {
            map.remove("proofValue");
        }
        _ => return Err("Proof entry must be a JSON object".to_string()),
    }

    let opts_bytes = serde_json_canonicalizer::to_vec(&proof_opts)
        .map_err(|e| format!("JCS canonicalization of proofOptions failed: {}", e))?;
    let opts_hash = Sha256::digest(&opts_bytes);

    let mut hash_data = [0u8; 64];
    hash_data[..32].copy_from_slice(&opts_hash);
    hash_data[32..64].copy_from_slice(doc_hash);
    Ok(hash_data)
}

/// Verify a single Ed25519 signature over `canonical_payload` using strict verification
/// (`verify_strict()` + weak-key rejection).
///
/// Supports explicit key encodings (64-char strict hex or Multikey `'z...'` 34B `[0xed, 0x01] + 32B`)
/// and explicit signature encodings (128-char strict hex, multibase `'z...'`/`'u...'`/`'m...'`, or raw 86/88-char Base64URL).
#[wasm_bindgen]
pub fn verify_credential_signature(
    public_key_str: &str,
    canonical_payload: &str,
    signature_str: &str,
) -> bool {
    let pk_trim = public_key_str.trim();
    let vk = if pk_trim.len() == 64 && pk_trim.bytes().all(|b| b.is_ascii_hexdigit()) {
        match extract_ed25519_key_from_hex(pk_trim) {
            Ok(k) => k,
            Err(_) => return false,
        }
    } else {
        match extract_ed25519_key_from_multibase(pk_trim) {
            Ok(k) => k,
            Err(_) => return false,
        }
    };

    let sig_trim = signature_str.trim();
    let sig_bytes = if sig_trim.len() == 128 && sig_trim.bytes().all(|b| b.is_ascii_hexdigit()) {
        match decode_hex_strict(sig_trim) {
            Ok(b) => b,
            Err(_) => return false,
        }
    } else if sig_trim.starts_with('z')
        || sig_trim.starts_with('u')
        || sig_trim.starts_with('U')
        || sig_trim.starts_with('m')
        || sig_trim.starts_with('M')
    {
        match decode_multibase_strict(sig_trim) {
            Ok(b) => b,
            Err(_) => return false,
        }
    } else if sig_trim.len() == 86 {
        match multibase::Base::Base64Url.decode(sig_trim) {
            Ok(b) => b,
            Err(_) => return false,
        }
    } else if sig_trim.len() == 88 && sig_trim.ends_with("==") {
        match multibase::Base::Base64UrlPad.decode(sig_trim) {
            Ok(b) => b,
            Err(_) => return false,
        }
    } else {
        return false;
    };

    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };
    let signature = Signature::from_bytes(&sig_arr);

    vk.verify_strict(canonical_payload.as_bytes(), &signature)
        .is_ok()
}

fn resolve_vm_id(did_id: &str, vm_ref: &str) -> String {
    let trimmed = vm_ref.trim();
    if trimmed.starts_with('#') {
        format!("{}{}", did_id, trimmed)
    } else {
        trimmed.to_string()
    }
}

fn value_includes_type(val: Option<&Value>, target: &str) -> bool {
    match val {
        Some(Value::String(s)) => s == target,
        Some(Value::Array(arr)) => arr.iter().any(|item| item.as_str() == Some(target)),
        _ => false,
    }
}

fn validate_v2_structure(vc: &Value) -> Vec<String> {
    let mut errs = Vec::new();

    // 1. JSON-LD 1.1 / W3C VC 2.0 @context check
    match vc.get("@context").and_then(|v| v.as_array()) {
        Some(ctx_arr) if !ctx_arr.is_empty() => {
            if ctx_arr[0].as_str() != Some(VC_V2_CONTEXT) {
                errs.push(format!(
                    "JSON-LD 1.1 violation: @context[0] MUST be '{}'",
                    VC_V2_CONTEXT
                ));
            }
        }
        _ => {
            errs.push(format!(
                "JSON-LD 1.1 violation: @context MUST be a non-empty array starting with '{}'",
                VC_V2_CONTEXT
            ));
        }
    }

    // 2. W3C VC 2.0 type check
    if !value_includes_type(vc.get("type"), "VerifiableCredential") {
        errs.push("VC 2.0 violation: 'type' MUST include 'VerifiableCredential'".to_string());
    }

    // 3. 1EdTech Open Badges 3.0 structural checks
    if value_includes_type(vc.get("type"), "OpenBadgeCredential") {
        let has_ob3_ctx = vc
            .get("@context")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().any(|c| c.as_str() == Some(OB_V3_CONTEXT)))
            .unwrap_or(false);
        if !has_ob3_ctx {
            errs.push(format!(
                "Open Badges 3.0 violation: @context MUST include '{}'",
                OB_V3_CONTEXT
            ));
        }

        match vc.get("credentialSubject").and_then(|v| v.as_object()) {
            Some(subj) => {
                if !value_includes_type(subj.get("type"), "AchievementSubject") {
                    errs.push(
                        "Open Badges 3.0 violation: credentialSubject.type MUST include 'AchievementSubject'"
                            .to_string(),
                    );
                }

                match subj.get("achievement").and_then(|v| v.as_object()) {
                    Some(ach) => {
                        let has_id = ach
                            .get("id")
                            .and_then(|v| v.as_str())
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false);
                        let has_name = ach
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false);
                        if !has_id {
                            errs.push(
                                "Open Badges 3.0 violation: credentialSubject.achievement.id MUST be a non-empty string"
                                    .to_string(),
                            );
                        }
                        if !has_name {
                            errs.push(
                                "Open Badges 3.0 violation: credentialSubject.achievement.name MUST be a non-empty string"
                                    .to_string(),
                            );
                        }
                        if !value_includes_type(ach.get("type"), "Achievement") {
                            errs.push(
                                "Open Badges 3.0 violation: credentialSubject.achievement.type MUST include 'Achievement'"
                                    .to_string(),
                            );
                        }
                    }
                    None => {
                        errs.push(
                            "Open Badges 3.0 violation: credentialSubject.achievement MUST be an object"
                                .to_string(),
                        );
                    }
                }
            }
            None => {
                errs.push(
                    "Open Badges 3.0 violation: credentialSubject MUST be an object".to_string(),
                );
            }
        }
    }

    errs
}

fn vm_is_mldsa65_candidate(resolved_id: &str, vm: Option<&Value>) -> bool {
    let lower_id = resolved_id.to_ascii_lowercase();
    if lower_id.contains("mldsa65") || lower_id.contains("ml-dsa-65") {
        return true;
    }
    if let Some(vm_obj) = vm {
        if let Some(t) = vm_obj.get("type").and_then(|v| v.as_str()) {
            let lower_t = t.to_ascii_lowercase();
            if lower_t.contains("mldsa65") || lower_t.contains("ml-dsa-65") {
                return true;
            }
        }
        if let Some(mb) = vm_obj.get("publicKeyMultibase").and_then(|v| v.as_str()) {
            if let Ok(bytes) = decode_multibase_strict(mb) {
                if bytes.len() == 1952
                    || (bytes.len() == 1954 && bytes[0..2] == MLDSA65_MULTICODEC_PREFIX)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn make_failed_detailed(
    canonical_hash: String,
    domain_type: String,
    ed25519_key_id: String,
    mldsa65_key_id: String,
    errors: Vec<String>,
) -> HybridVcVerificationDetailed {
    HybridVcVerificationDetailed {
        result: HybridVcVerificationResult {
            verified: false,
            ed25519_valid: false,
            mldsa65_valid: false,
            canonical_hash,
            domain_type,
            spec_profile: SPEC_PROFILE_UNVERIFIED.to_string(),
            errors,
        },
        ed25519_key_id,
        mldsa65_key_id,
    }
}

/// Core 6-standard Hybrid W3C Verifiable Credential verifier.
///
/// Implements:
/// 1. W3C Data Integrity v2 hashing (`SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))`)
/// 2. Explicit read-only legacy fallback (`kawsay-jcs-v1-legacy`) over raw `JCS(unsecuredDocument)`
/// 3. JSON-LD 1.1 + Open Badges 3.0 structural validation (enforced in v2 mode) + ISO-8601 temporal checks
/// 4. DID Web 1.0 strict `verificationMethod` + `assertionMethod` binding & duplicate cryptosuite rejection
/// 5. Strict Ed25519 (`verify_strict()` + `!is_weak()`) & ML-DSA-65 (`[0xae, 0x24]` + 1952B or raw 1952B) + fail-closed PQC downgrade guard
pub fn verify_hybrid_vc_detailed(
    vc_json: &str,
    did_doc_json: &str,
    now_iso: Option<&str>,
) -> HybridVcVerificationDetailed {
    let vc_val: Value = match serde_json::from_str::<Value>(vc_json) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return make_failed_detailed(
                String::new(),
                "UNKNOWN".to_string(),
                String::new(),
                String::new(),
                vec!["VC JSON root must be a JSON object".to_string()],
            );
        }
        Err(e) => {
            return make_failed_detailed(
                String::new(),
                "UNKNOWN".to_string(),
                String::new(),
                String::new(),
                vec![format!("Invalid VC JSON: {}", e)],
            );
        }
    };

    let did_val: Value = match serde_json::from_str::<Value>(did_doc_json) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return make_failed_detailed(
                String::new(),
                "UNKNOWN".to_string(),
                String::new(),
                String::new(),
                vec!["DID document JSON root must be a JSON object".to_string()],
            );
        }
        Err(e) => {
            return make_failed_detailed(
                String::new(),
                "UNKNOWN".to_string(),
                String::new(),
                String::new(),
                vec![format!("Invalid DID document JSON: {}", e)],
            );
        }
    };

    // Determine domain type (prefix-safe)
    let domain_type = if let Some(dt) = vc_val
        .pointer("/credentialSubject/domainType")
        .and_then(|v| v.as_str())
    {
        dt.to_string()
    } else if let Some(t) = vc_val.get("credential_type").and_then(|v| v.as_str()) {
        t.to_string()
    } else if let Some(id_str) = vc_val.get("id").and_then(|v| v.as_str()) {
        let inspected = inspect_credential_prefix(id_str);
        if inspected == "UNKNOWN" {
            if let Some(ach_id) = vc_val
                .pointer("/credentialSubject/achievement/id")
                .and_then(|v| v.as_str())
            {
                let ach_inspected = inspect_credential_prefix(ach_id);
                if ach_inspected != "UNKNOWN" {
                    ach_inspected
                } else {
                    "EDU".to_string()
                }
            } else {
                "EDU".to_string()
            }
        } else {
            inspected
        }
    } else {
        "EDU".to_string()
    };

    // Canonicalize unsecured VC document
    let (canonical_bytes, doc_hash, canonical_hash) = match canonicalize_unsecured_vc(&vc_val) {
        Ok(res) => res,
        Err(e) => {
            return make_failed_detailed(
                String::new(),
                domain_type,
                String::new(),
                String::new(),
                vec![e],
            );
        }
    };

    // Parse DID document id, verificationMethod, assertionMethod
    let did_id = match did_val
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(id) => id,
        None => {
            return make_failed_detailed(
                canonical_hash,
                domain_type,
                String::new(),
                String::new(),
                vec!["DID document missing non-empty 'id'".to_string()],
            );
        }
    };

    let mut errors: Vec<String> = Vec::new();
    let mut policy_failed = false;

    // Optional issuer DID match check (if VC issuer specifies a did: identifier)
    let vc_issuer_did = vc_val
        .get("issuer")
        .and_then(|iss| {
            iss.as_str()
                .or_else(|| iss.get("id").and_then(|v| v.as_str()))
        })
        .map(|s| s.trim());
    if let Some(iss_str) = vc_issuer_did {
        if iss_str.starts_with("did:") && iss_str != did_id {
            errors.push(format!(
                "VC issuer DID '{}' does not match DID document id '{}'",
                iss_str, did_id
            ));
            policy_failed = true;
        }
    }

    let mut vm_map: HashMap<String, &Value> = HashMap::new();
    if let Some(vm_array) = did_val.get("verificationMethod").and_then(|v| v.as_array()) {
        for vm in vm_array {
            if let Some(raw_id) = vm
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                let resolved = resolve_vm_id(did_id, raw_id);
                vm_map.insert(resolved, vm);
            }
        }
    } else {
        errors.push("DID document missing 'verificationMethod' array".to_string());
        return make_failed_detailed(
            canonical_hash,
            domain_type,
            String::new(),
            String::new(),
            errors,
        );
    }

    let mut authorized_assertion_ids: HashSet<String> = HashSet::new();
    if let Some(am_array) = did_val.get("assertionMethod").and_then(|v| v.as_array()) {
        for entry in am_array {
            if let Some(ref_str) = entry.as_str().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                authorized_assertion_ids.insert(resolve_vm_id(did_id, ref_str));
            } else if let Some(obj) = entry.as_object() {
                if let Some(raw_id) = obj
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    let resolved = resolve_vm_id(did_id, raw_id);
                    authorized_assertion_ids.insert(resolved.clone());
                    vm_map.insert(resolved, entry);
                }
            }
        }
    }

    if authorized_assertion_ids.is_empty() {
        errors.push("DID document missing authorized 'assertionMethod' entries".to_string());
        return make_failed_detailed(
            canonical_hash,
            domain_type,
            String::new(),
            String::new(),
            errors,
        );
    }

    // Check whether DID assertionMethod authorizes any ML-DSA-65 key (Fail-Closed Downgrade Guard)
    let mut did_requires_mldsa65 = false;
    let mut default_mldsa65_key_id = String::new();
    for auth_id in &authorized_assertion_ids {
        let vm = vm_map.get(auth_id).copied();
        if vm_is_mldsa65_candidate(auth_id, vm) {
            did_requires_mldsa65 = true;
            if default_mldsa65_key_id.is_empty() {
                default_mldsa65_key_id = auth_id.clone();
            }
        }
    }

    // Extract and validate VC proof(s)
    let proof_node = match vc_val.get("proof") {
        Some(p) => p,
        None => {
            errors.push("Missing 'proof' in Verifiable Credential".to_string());
            return make_failed_detailed(
                canonical_hash,
                domain_type,
                String::new(),
                default_mldsa65_key_id,
                errors,
            );
        }
    };

    let proof_list: Vec<&Value> = match proof_node {
        Value::Array(arr) => {
            if arr.is_empty() {
                errors.push("Credential 'proof' array is empty".to_string());
                return make_failed_detailed(
                    canonical_hash,
                    domain_type,
                    String::new(),
                    default_mldsa65_key_id,
                    errors,
                );
            }
            arr.iter().collect()
        }
        Value::Object(_) => vec![proof_node],
        _ => {
            errors.push("Credential 'proof' must be a JSON object or array".to_string());
            return make_failed_detailed(
                canonical_hash,
                domain_type,
                String::new(),
                default_mldsa65_key_id,
                errors,
            );
        }
    };

    let mut ed_proof_obj: Option<&Value> = None;
    let mut ml_proof_obj: Option<&Value> = None;
    let mut ed_duplicate = false;
    let mut ml_duplicate = false;

    for proof in proof_list {
        if !proof.is_object() {
            errors.push("Proof entry is not a JSON object".to_string());
            policy_failed = true;
            continue;
        }

        let purpose = proof
            .get("proofPurpose")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if purpose != "assertionMethod" {
            errors.push(format!(
                "Invalid proofPurpose '{}' (must be 'assertionMethod')",
                purpose
            ));
            policy_failed = true;
            continue;
        }

        let vm_ref = proof
            .get("verificationMethod")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .unwrap_or("");
        if vm_ref.is_empty() {
            errors.push("Proof missing non-empty 'verificationMethod'".to_string());
            policy_failed = true;
            continue;
        }

        let cs = proof
            .get("cryptosuite")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let p_type = proof.get("type").and_then(|v| v.as_str()).unwrap_or("");

        let is_ed = cs == "eddsa-jcs-2022" || (cs.is_empty() && p_type == "Ed25519Signature2020");
        let is_ml = cs == "mldsa65-jcs-2024" || (cs.is_empty() && p_type.contains("MlDsa"));

        if is_ed {
            if ed_proof_obj.is_some() {
                errors.push("Duplicate Ed25519 cryptosuite proof rejected".to_string());
                ed_duplicate = true;
                policy_failed = true;
            } else {
                ed_proof_obj = Some(proof);
            }
        } else if is_ml {
            if ml_proof_obj.is_some() {
                errors.push("Duplicate ML-DSA-65 cryptosuite proof rejected".to_string());
                ml_duplicate = true;
                policy_failed = true;
            } else {
                ml_proof_obj = Some(proof);
            }
        } else {
            errors.push(format!(
                "Unsupported proof cryptosuite '{}' / type '{}'",
                cs, p_type
            ));
            policy_failed = true;
        }
    }

    // Bind & prepare Ed25519 proof verification
    let mut ed25519_key_id = String::new();
    let mut ed_ready: Option<(VerifyingKey, Signature, [u8; 64])> = None;
    if let Some(p_ed) = ed_proof_obj {
        if !ed_duplicate {
            let vm_ref = p_ed
                .get("verificationMethod")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let resolved_vm = resolve_vm_id(did_id, vm_ref);
            ed25519_key_id = resolved_vm.clone();

            let vm_entry = vm_map.get(&resolved_vm).copied();
            if vm_entry.is_none() {
                errors.push(format!(
                    "Ed25519 verificationMethod '{}' not found in DID document",
                    resolved_vm
                ));
            } else if !authorized_assertion_ids.contains(&resolved_vm) {
                errors.push(format!(
                    "Ed25519 verificationMethod '{}' is not authorized in DID assertionMethod",
                    resolved_vm
                ));
            } else if let Some(vm) = vm_entry {
                match extract_ed25519_key_from_vm(vm) {
                    Ok(vk) => {
                        let pv = p_ed
                            .get("proofValue")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        match decode_multibase_strict(pv) {
                            Ok(sig_bytes) => {
                                if sig_bytes.len() == 64 {
                                    let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
                                    let sig = Signature::from_bytes(&sig_arr);
                                    match compute_di_v2_hash_data(&doc_hash, p_ed) {
                                        Ok(hash_data) => {
                                            ed_ready = Some((vk, sig, hash_data));
                                        }
                                        Err(e) => errors.push(e),
                                    }
                                } else {
                                    errors.push(format!(
                                        "Ed25519 signature invalid length (expected 64, got {})",
                                        sig_bytes.len()
                                    ));
                                }
                            }
                            Err(e) => errors.push(format!(
                                "Ed25519 proofValue strict multibase decode failed: {}",
                                e
                            )),
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
    } else if !policy_failed {
        errors.push("VC missing Ed25519 proof (eddsa-jcs-2022)".to_string());
    } else if ed_proof_obj.is_none() {
        errors.push("VC missing valid Ed25519 proof (eddsa-jcs-2022)".to_string());
    }

    // Bind & prepare ML-DSA-65 proof verification
    let mut mldsa65_key_id = default_mldsa65_key_id;
    let mut ml_ready: Option<(ml_dsa_65::PublicKey, [u8; 3309], [u8; 64])> = None;
    if let Some(p_ml) = ml_proof_obj {
        if !ml_duplicate {
            let vm_ref = p_ml
                .get("verificationMethod")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let resolved_vm = resolve_vm_id(did_id, vm_ref);
            mldsa65_key_id = resolved_vm.clone();

            let vm_entry = vm_map.get(&resolved_vm).copied();
            if vm_entry.is_none() {
                errors.push(format!(
                    "ML-DSA-65 verificationMethod '{}' not found in DID document",
                    resolved_vm
                ));
            } else if !authorized_assertion_ids.contains(&resolved_vm) {
                errors.push(format!(
                    "ML-DSA-65 verificationMethod '{}' is not authorized in DID assertionMethod",
                    resolved_vm
                ));
            } else if let Some(vm) = vm_entry {
                match extract_mldsa65_key_from_vm(vm) {
                    Ok(pk) => {
                        let pv = p_ml
                            .get("proofValue")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        match decode_multibase_strict(pv) {
                            Ok(sig_bytes) => {
                                if sig_bytes.len() == 3309 {
                                    let sig_arr: [u8; 3309] = sig_bytes.try_into().unwrap();
                                    match compute_di_v2_hash_data(&doc_hash, p_ml) {
                                        Ok(hash_data) => {
                                            ml_ready = Some((pk, sig_arr, hash_data));
                                        }
                                        Err(e) => errors.push(e),
                                    }
                                } else {
                                    errors.push(format!(
                                        "ML-DSA-65 signature invalid length (expected 3309, got {})",
                                        sig_bytes.len()
                                    ));
                                }
                            }
                            Err(e) => errors.push(format!(
                                "ML-DSA-65 proofValue strict multibase decode failed: {}",
                                e
                            )),
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
    } else if did_requires_mldsa65 {
        errors.push(
            "PQC downgrade guard triggered: DID assertionMethod authorizes ML-DSA-65 key, but VC omits mldsa65-jcs-2024 proof"
                .to_string(),
        );
    }

    // Execute cryptographic verification: W3C DI v2 FIRST, explicit legacy v1 fallback SECOND
    let (ed_v2_ok, ed_v1_ok) = if let Some((ref vk, ref sig, ref hash_data)) = ed_ready {
        let v2 = vk.verify_strict(hash_data, sig).is_ok();
        let v1 = if v2 {
            false
        } else {
            vk.verify_strict(&canonical_bytes, sig).is_ok()
        };
        (v2, v1)
    } else {
        (false, false)
    };

    let (ml_v2_ok, ml_v1_ok) = if let Some((ref pk, ref sig_arr, ref hash_data)) = ml_ready {
        let v2 = pk.verify(hash_data, sig_arr, &[]);
        let v1 = if v2 {
            false
        } else {
            pk.verify(&canonical_bytes, sig_arr, &[])
        };
        (v2, v1)
    } else {
        (false, false)
    };

    let ml_required = did_requires_mldsa65 || ml_proof_obj.is_some();
    let v2_crypto_ok = ed_v2_ok && (!ml_required || ml_v2_ok);
    let v1_crypto_ok = !v2_crypto_ok && ed_v1_ok && (!ml_required || ml_v1_ok);

    if !v2_crypto_ok && !v1_crypto_ok {
        if ed_ready.is_some() && !ed_v2_ok && !ed_v1_ok {
            errors.push("Ed25519 signature verification failed".to_string());
        }
        if ml_ready.is_some() && !ml_v2_ok && !ml_v1_ok {
            errors.push("ML-DSA-65 signature verification failed".to_string());
        }
        if ml_required && ((ed_v2_ok && ml_v1_ok) || (ed_v1_ok && ml_v2_ok)) {
            errors.push(
                "Mixed signature profiles rejected: Ed25519 and ML-DSA-65 proofs must use the same Data Integrity version"
                    .to_string(),
            );
        }
    }

    // Temporal checks (always enforced when validFrom/validUntil or now_iso are present)
    errors.extend(validate_temporal_fields(&vc_val, now_iso));

    // JSON-LD 1.1 & Open Badges 3.0 structural checks (strictly enforced in v2 mode)
    if v2_crypto_ok {
        errors.extend(validate_v2_structure(&vc_val));
    }

    let ed25519_valid = ed_v2_ok || ed_v1_ok;
    let mldsa65_valid = ml_v2_ok || ml_v1_ok;

    let (verified, spec_profile) = if errors.is_empty() && !policy_failed && v2_crypto_ok {
        (true, SPEC_PROFILE_V2.to_string())
    } else if errors.is_empty() && !policy_failed && v1_crypto_ok {
        (true, SPEC_PROFILE_LEGACY_V1.to_string())
    } else {
        (false, SPEC_PROFILE_UNVERIFIED.to_string())
    };

    HybridVcVerificationDetailed {
        result: HybridVcVerificationResult {
            verified,
            ed25519_valid,
            mldsa65_valid,
            canonical_hash,
            domain_type,
            spec_profile,
            errors,
        },
        ed25519_key_id,
        mldsa65_key_id,
    }
}

/// Deterministic Hybrid W3C Verifiable Credential Verifier WASM entry point.
/// Returns JSON string of `HybridVcVerificationResult` including `spec_profile`.
#[wasm_bindgen]
pub fn verify_hybrid_vc(vc_json: &str, did_doc_json: &str) -> String {
    let detailed = verify_hybrid_vc_detailed(vc_json, did_doc_json, None);
    serde_json::to_string(&detailed.result).unwrap_or_else(|e| {
        format!(
            "{{\"verified\":false,\"ed25519_valid\":false,\"mldsa65_valid\":false,\"canonical_hash\":\"\",\"domain_type\":\"UNKNOWN\",\"spec_profile\":\"unverified\",\"errors\":[\"Serialization error: {}\"]}}",
            e
        )
    })
}

/// Hybrid W3C Verifiable Credential Verifier with explicit temporal evaluation timestamp (`now_iso`).
#[wasm_bindgen]
pub fn verify_hybrid_vc_at(vc_json: &str, did_doc_json: &str, now_iso: &str) -> String {
    let detailed = verify_hybrid_vc_detailed(vc_json, did_doc_json, Some(now_iso));
    serde_json::to_string(&detailed.result).unwrap_or_else(|e| {
        format!(
            "{{\"verified\":false,\"ed25519_valid\":false,\"mldsa65_valid\":false,\"canonical_hash\":\"\",\"domain_type\":\"UNKNOWN\",\"spec_profile\":\"unverified\",\"errors\":[\"Serialization error: {}\"]}}",
            e
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use fips204::traits::Signer as FipsSigner;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::Write;

    fn run_with_large_stack<F: FnOnce() + Send + 'static>(f: F) {
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .expect("Failed to spawn large-stack test thread");
        handle.join().expect("Large-stack test thread panicked");
    }

    fn ephemeral_ed25519() -> SigningKey {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).expect("CSPRNG failed");
        SigningKey::from_bytes(&seed)
    }

    fn ephemeral_mldsa65() -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
        ml_dsa_65::try_keygen().expect("ML-DSA-65 ephemeral keygen failed")
    }

    fn encode_ed25519_multikey(sk: &SigningKey) -> String {
        let mut buf = Vec::with_capacity(34);
        buf.extend_from_slice(&ED25519_MULTICODEC_PREFIX);
        buf.extend_from_slice(sk.verifying_key().as_bytes());
        multibase::encode(multibase::Base::Base58Btc, &buf)
    }

    fn encode_mldsa65_multikey(pk: &ml_dsa_65::PublicKey, with_multicodec: bool) -> String {
        let raw: [u8; 1952] = pk.clone().into_bytes();
        if with_multicodec {
            let mut buf = Vec::with_capacity(1954);
            buf.extend_from_slice(&MLDSA65_MULTICODEC_PREFIX);
            buf.extend_from_slice(&raw);
            multibase::encode(multibase::Base::Base58Btc, &buf)
        } else {
            multibase::encode(multibase::Base::Base58Btc, raw)
        }
    }

    fn build_did_doc(
        did: &str,
        ed_mb: &str,
        ml_mb: Option<&str>,
        authorize_ml: bool,
        use_relative_fragments: bool,
    ) -> Value {
        let ed_id = format!("{}#key-ed25519", did);
        let ml_id = format!("{}#key-mldsa65", did);

        let mut vms = vec![json!({
            "id": ed_id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": ed_mb
        })];
        let mut assertions = vec![json!(if use_relative_fragments {
            "#key-ed25519"
        } else {
            ed_id.as_str()
        })];

        if let Some(ml) = ml_mb {
            vms.push(json!({
                "id": ml_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": ml
            }));
            if authorize_ml {
                assertions.push(json!(if use_relative_fragments {
                    "#key-mldsa65"
                } else {
                    ml_id.as_str()
                }));
            }
        }

        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": did,
            "verificationMethod": vms,
            "assertionMethod": assertions
        })
    }

    fn build_ob3_unsecured_vc(did: &str) -> Value {
        json!({
            "@context": [
                VC_V2_CONTEXT,
                OB_V3_CONTEXT
            ],
            "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "type": ["VerifiableCredential", "OpenBadgeCredential"],
            "issuer": {
                "id": did,
                "type": ["Profile"],
                "name": "Synthetic Reference Academy"
            },
            "validFrom": "2026-10-14T04:06:10Z",
            "validUntil": "2030-10-14T04:06:10Z",
            "credentialSubject": {
                "id": "urn:example:recipient:ephemeral01",
                "type": ["AchievementSubject"],
                "name": "Synthetic Subject",
                "achievement": {
                    "id": "urn:example:achievement:KWS-2026-ABCD-EFG2",
                    "type": ["Achievement"],
                    "name": "Post-Quantum Cryptography Mastery"
                }
            }
        })
    }

    fn sign_vc_v2(
        unsecured: &Value,
        did: &str,
        ed_sk: &SigningKey,
        ml_sk: Option<&ml_dsa_65::PrivateKey>,
        created: &str,
    ) -> Value {
        let (_, doc_hash, canonical_hash) =
            canonicalize_unsecured_vc(unsecured).expect("canonicalize failed");

        let mut proofs = Vec::new();

        let mut ed_proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": created,
            "verificationMethod": format!("{}#key-ed25519", did),
            "proofPurpose": "assertionMethod"
        });
        let ed_hash_data = compute_di_v2_hash_data(&doc_hash, &ed_proof).unwrap();
        let ed_sig = ed_sk.sign(&ed_hash_data);
        ed_proof["proofValue"] = json!(multibase::encode(
            multibase::Base::Base58Btc,
            ed_sig.to_bytes()
        ));
        proofs.push(ed_proof);

        if let Some(sk_ml) = ml_sk {
            let mut ml_proof = json!({
                "type": "DataIntegrityProof",
                "cryptosuite": "mldsa65-jcs-2024",
                "created": created,
                "verificationMethod": format!("{}#key-mldsa65", did),
                "proofPurpose": "assertionMethod"
            });
            let ml_hash_data = compute_di_v2_hash_data(&doc_hash, &ml_proof).unwrap();
            let ml_sig: [u8; 3309] = sk_ml.try_sign(&ml_hash_data, &[]).expect("ml sign failed");
            ml_proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, ml_sig));
            proofs.push(ml_proof);
        }

        let mut signed = unsecured.clone();
        signed["canonicalHash"] = json!(canonical_hash);
        signed["proof"] = Value::Array(proofs);
        signed
    }

    fn sign_vc_legacy_v1(
        unsecured: &Value,
        did: &str,
        ed_sk: &SigningKey,
        ml_sk: &ml_dsa_65::PrivateKey,
        created: &str,
    ) -> Value {
        let (canonical_bytes, _, canonical_hash) =
            canonicalize_unsecured_vc(unsecured).expect("canonicalize failed");
        let ed_sig = ed_sk.sign(&canonical_bytes);
        let ml_sig: [u8; 3309] = ml_sk
            .try_sign(&canonical_bytes, &[])
            .expect("ml sign failed");

        let mut signed = unsecured.clone();
        signed["canonicalHash"] = json!(canonical_hash);
        signed["proof"] = json!([
            {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": created,
                "verificationMethod": format!("{}#key-ed25519", did),
                "proofPurpose": "assertionMethod",
                "proofValue": multibase::encode(multibase::Base::Base58Btc, ed_sig.to_bytes())
            },
            {
                "type": "DataIntegrityProof",
                "cryptosuite": "mldsa65-jcs-2024",
                "created": created,
                "verificationMethod": format!("{}#key-mldsa65", did),
                "proofPurpose": "assertionMethod",
                "proofValue": multibase::encode(multibase::Base::Base58Btc, ml_sig)
            }
        ]);
        signed
    }

    #[test]
    fn test_inspect_credential_prefix_precedence() {
        assert_eq!(inspect_credential_prefix("KWS-2026-PKR2-ABCD"), "EDU");
        assert_eq!(inspect_credential_prefix("KMY-EDU-PKR1-ABCD"), "EDU");
        assert_eq!(inspect_credential_prefix("KMY-PKR-ABCD-EFG2"), "PUKARA");
        assert_eq!(inspect_credential_prefix("KMY-EDU-ABCD-EFG2"), "EDU");
        assert_eq!(inspect_credential_prefix("KWS-2026-ABCD-EFG2"), "EDU");
        assert_eq!(inspect_credential_prefix("KMY-TTL-ABCD-EFG2"), "TITLE");
        assert_eq!(inspect_credential_prefix("KMY-MEM-ABCD-EFG2"), "MEMBERSHIP");
        assert_eq!(inspect_credential_prefix("RANDOM-9999"), "UNKNOWN");
    }

    #[test]
    fn test_validate_serial_checksum_strict_crockford_and_feature_flag() {
        // Compute valid KWS-2026-PKR2-AB3<chk> and KWS-2026-WXYZ-789<chk> serials dynamically
        let chk = compute_checksum_char("2026PKR2AB3");
        let valid_kws = format!("KWS-2026-PKR2-AB3{}", chk);
        assert!(validate_serial_checksum(&valid_kws));
        assert_eq!(inspect_credential_prefix(&valid_kws), "EDU");

        let chk2 = compute_checksum_char("2026WXYZ789");
        let valid_kws2 = format!("KWS-2026-WXYZ-789{}", chk2);
        assert!(validate_serial_checksum(&valid_kws2));

        // Valid KMY domain (3-4 uppercase ASCII letters)
        let kmy_chk = compute_checksum_char("EDUABCD789");
        let valid_kmy = format!("KMY-EDU-ABCD-789{}", kmy_chk);
        assert!(validate_serial_checksum(&valid_kmy));

        // Reject invalid Crockford chars ('0', '1', 'I', 'O') in c1/c2 even if checksum matches
        let bad_c1_chk = compute_checksum_char("2026O1I0AB3");
        assert!(!validate_serial_checksum(&format!(
            "KWS-2026-O1I0-AB3{}",
            bad_c1_chk
        )));

        // Reject non-4-digit year in KWS
        assert!(!validate_serial_checksum("KWS-20AB-ABCD-789H"));
        // Reject numeric domain in KMY
        assert!(!validate_serial_checksum("KMY-123-ABCD-789H"));
        // Reject multi-byte UTF-8 without panicking
        assert!(!validate_serial_checksum("KWS-2026-éé-éé"));

        // Feature-gated legacy 3-segment codes
        #[cfg(feature = "kawsay-legacy-seeds")]
        {
            assert!(validate_serial_checksum("KMY-PKR-0042"));
            assert!(validate_serial_checksum("KMY-EDU-0042"));
            assert!(validate_serial_checksum("KMY-TTL-0042"));
            assert!(validate_serial_checksum("KMY-MEM-0042"));
        }
        #[cfg(not(feature = "kawsay-legacy-seeds"))]
        {
            assert!(!validate_serial_checksum("KMY-PKR-0042"));
            assert!(!validate_serial_checksum("KMY-EDU-0042"));
            assert!(!validate_serial_checksum("KMY-TTL-0042"));
            assert!(!validate_serial_checksum("KMY-MEM-0042"));
        }
    }

    #[test]
    fn test_canonicalize_payload_strict_result() {
        let json = r#"{"z":1,"a":2,"proof":{"sig":"xyz"},"canonicalHash":"abc"}"#;
        let canon = canonicalize_payload_internal(json).expect("valid JSON must canonicalize");
        assert_eq!(canon, r#"{"a":2,"z":1}"#);

        let err = canonicalize_payload_internal("{not valid json").unwrap_err();
        assert!(err.contains("Invalid JSON"));
    }

    #[test]
    fn test_strict_decoders_no_silent_cross_fallback() {
        // Valid multibase 'z...' MUST fail strict hex decoder
        assert!(decode_hex_strict("z6MkpEgwSV8Ygbry2kW7iMw5WuFBDViJMDtXVHZ5y7HkXRKQ").is_err());
        // Valid 64-char raw hex MUST fail strict multibase decoder
        let raw_hex = "a".repeat(64);
        assert!(decode_multibase_strict(&raw_hex).is_err());
        // Valid strict hex succeeds
        assert_eq!(
            decode_hex_strict("deadbeef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn test_bitstring_status_list_roundtrip_and_dos() {
        // Roundtrip with herd-privacy minimum (131,072 bits) and MSB-first check
        let encoded =
            encode_bitstring_status_internal(&[0, 1, 7, 8, 42, 131_071], 100).expect("encode ok");
        assert!(
            encoded.starts_with('u'),
            "Must emit W3C 'u' multibase Base64URL"
        );

        // Verify flagged bits
        for &idx in &[0u32, 1, 7, 8, 42, 131_071] {
            assert!(
                verify_bitstring_status_internal(&encoded, idx).unwrap(),
                "Index {} must be flagged",
                idx
            );
        }
        // Verify adjacent clear bits (proves MSB-first exact bit positioning!)
        for &idx in &[2u32, 3, 6, 9, 41, 43, 131_070] {
            assert!(
                !verify_bitstring_status_internal(&encoded, idx).unwrap(),
                "Index {} must be clear",
                idx
            );
        }
        // Verify raw Base64URL (without 'u' prefix) is also accepted
        assert!(verify_bitstring_status_internal(&encoded[1..], 42).unwrap());
        assert!(!verify_bitstring_status_internal(&encoded[1..], 43).unwrap());

        // Verify dynamically generated empty 131,072-bit status list has all bits clear
        let empty_list = encode_bitstring_status_internal(&[], BITSTRING_MIN_BITS).unwrap();
        assert!(!verify_bitstring_status_internal(&empty_list, 0).unwrap());
        assert!(!verify_bitstring_status_internal(&empty_list, 1).unwrap());
        assert!(!verify_bitstring_status_internal(&empty_list, 131_071).unwrap());

        // Out-of-bounds index MUST fail
        assert!(verify_bitstring_status_internal(&encoded, 131_072).is_err());

        // Truncated gzip MUST fail
        assert!(verify_bitstring_status_internal("uH4sI", 0).is_err());

        // >1 MiB gzip bomb DoS protection MUST fail
        let bomb_raw = vec![0u8; BITSTRING_MAX_DECOMPRESSED_BYTES + 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&bomb_raw).unwrap();
        let bomb_compressed = gz.finish().unwrap();
        let bomb_encoded = multibase::encode(multibase::Base::Base64Url, &bomb_compressed);
        let bomb_err = verify_bitstring_status_internal(&bomb_encoded, 0).unwrap_err();
        assert!(
            bomb_err.contains("DoS protection"),
            "Expected DoS cap error, got: {}",
            bomb_err
        );
    }

    #[test]
    fn test_v2_hybrid_ob3_positive_both_mldsa_key_formats_and_relative_fragment() {
        run_with_large_stack(|| {
            let did = "did:web:issuer.example:edu";
            let ed_sk = ephemeral_ed25519();
            let (ml_pk, ml_sk) = ephemeral_mldsa65();
            let ed_mb = encode_ed25519_multikey(&ed_sk);

            let unsecured = build_ob3_unsecured_vc(did);
            let signed_vc = sign_vc_v2(
                &unsecured,
                did,
                &ed_sk,
                Some(&ml_sk),
                "2026-10-14T04:06:10Z",
            );
            let vc_str = serde_json::to_string(&signed_vc).unwrap();

            // 1. W3C Multikey [0xae, 0x24] + 1952B (1954 bytes total)
            let ml_mb_prefixed = encode_mldsa65_multikey(&ml_pk, true);
            let did_prefixed = build_did_doc(did, &ed_mb, Some(&ml_mb_prefixed), true, false);
            let res: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&vc_str, &did_prefixed.to_string()))
                    .unwrap();
            assert!(res.verified, "errors: {:?}", res.errors);
            assert!(res.ed25519_valid);
            assert!(res.mldsa65_valid);
            assert_eq!(res.spec_profile, SPEC_PROFILE_V2);
            assert!(res.errors.is_empty());

            // 2. Raw 1952B ML-DSA-65 (raw 1952-byte FIPS 204 format) + relative #frag assertionMethod
            let ml_mb_raw = encode_mldsa65_multikey(&ml_pk, false);
            let did_raw = build_did_doc(did, &ed_mb, Some(&ml_mb_raw), true, true);
            let res_raw: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&vc_str, &did_raw.to_string())).unwrap();
            assert!(res_raw.verified, "errors: {:?}", res_raw.errors);
            assert_eq!(res_raw.spec_profile, SPEC_PROFILE_V2);

            // 3. Temporal check via verify_hybrid_vc_at
            let res_in_window: HybridVcVerificationResult = serde_json::from_str(
                &verify_hybrid_vc_at(&vc_str, &did_prefixed.to_string(), "2027-01-01T00:00:00Z"),
            )
            .unwrap();
            assert!(res_in_window.verified);

            let res_expired: HybridVcVerificationResult = serde_json::from_str(
                &verify_hybrid_vc_at(&vc_str, &did_prefixed.to_string(), "2031-01-01T00:00:00Z"),
            )
            .unwrap();
            assert!(!res_expired.verified);
            assert_eq!(res_expired.spec_profile, SPEC_PROFILE_UNVERIFIED);
        });
    }

    #[test]
    fn test_adversarial_tampered_context_proof_options_and_subject() {
        run_with_large_stack(|| {
            let did = "did:web:issuer.example:edu";
            let ed_sk = ephemeral_ed25519();
            let (ml_pk, ml_sk) = ephemeral_mldsa65();
            let ed_mb = encode_ed25519_multikey(&ed_sk);
            let ml_mb = encode_mldsa65_multikey(&ml_pk, true);
            let did_doc = build_did_doc(did, &ed_mb, Some(&ml_mb), true, false);
            let did_str = did_doc.to_string();

            let unsecured = build_ob3_unsecured_vc(did);
            let signed_vc = sign_vc_v2(
                &unsecured,
                did,
                &ed_sk,
                Some(&ml_sk),
                "2026-10-14T04:06:10Z",
            );

            // A. Tampered @context
            let mut tampered_ctx = signed_vc.clone();
            tampered_ctx["@context"] = json!(["https://evil.example/v2", OB_V3_CONTEXT]);
            let r1: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&tampered_ctx.to_string(), &did_str))
                    .unwrap();
            assert!(!r1.verified);
            assert_eq!(r1.spec_profile, SPEC_PROFILE_UNVERIFIED);

            // B. Tampered proofOptions (altered `created` timestamp on Ed25519 proof)
            let mut tampered_opts = signed_vc.clone();
            tampered_opts["proof"][0]["created"] = json!("2026-10-14T04:06:11Z");
            let r2: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&tampered_opts.to_string(), &did_str))
                    .unwrap();
            assert!(!r2.verified);
            assert!(!r2.ed25519_valid);
            assert_eq!(r2.spec_profile, SPEC_PROFILE_UNVERIFIED);

            // C. Tampered credentialSubject
            let mut tampered_subj = signed_vc.clone();
            tampered_subj["credentialSubject"]["name"] = json!("Mallory");
            let r3: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&tampered_subj.to_string(), &did_str))
                    .unwrap();
            assert!(!r3.verified);
            assert!(!r3.ed25519_valid);
            assert!(!r3.mldsa65_valid);
            assert_eq!(r3.spec_profile, SPEC_PROFILE_UNVERIFIED);

            // D. Structurally invalid Open Badges 3.0 VC signed cleanly in v2 MUST fail
            let mut bad_ob3 = build_ob3_unsecured_vc(did);
            bad_ob3["credentialSubject"]["type"] = json!(["WrongType"]);
            let signed_bad_ob3 =
                sign_vc_v2(&bad_ob3, did, &ed_sk, Some(&ml_sk), "2026-10-14T04:06:10Z");
            let r4: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&signed_bad_ob3.to_string(), &did_str))
                    .unwrap();
            assert!(!r4.verified);
            assert_eq!(r4.spec_profile, SPEC_PROFILE_UNVERIFIED);
            assert!(r4.errors.iter().any(|e| e.contains("AchievementSubject")));

            // E. validUntil < validFrom signed cleanly MUST fail
            let mut bad_time = build_ob3_unsecured_vc(did);
            bad_time["validUntil"] = json!("2025-01-01T00:00:00Z");
            let signed_bad_time =
                sign_vc_v2(&bad_time, did, &ed_sk, Some(&ml_sk), "2026-10-14T04:06:10Z");
            let r5: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&signed_bad_time.to_string(), &did_str))
                    .unwrap();
            assert!(!r5.verified);
            assert!(r5.errors.iter().any(|e| e.contains("validUntil")));
        });
    }

    #[test]
    fn test_adversarial_pqc_downgrade_unauthorized_vm_and_duplicate_cryptosuite() {
        run_with_large_stack(|| {
            let did = "did:web:issuer.example:edu";
            let ed_sk = ephemeral_ed25519();
            let (ml_pk, ml_sk) = ephemeral_mldsa65();
            let ed_mb = encode_ed25519_multikey(&ed_sk);
            let ml_mb = encode_mldsa65_multikey(&ml_pk, true);
            let unsecured = build_ob3_unsecured_vc(did);

            // 1. PQC downgrade attack: DID authorizes #key-mldsa65, VC omits ML-DSA-65 proof
            let did_with_pqc = build_did_doc(did, &ed_mb, Some(&ml_mb), true, false);
            let vc_ed_only = sign_vc_v2(&unsecured, did, &ed_sk, None, "2026-10-14T04:06:10Z");
            let r_downgrade: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
                &vc_ed_only.to_string(),
                &did_with_pqc.to_string(),
            ))
            .unwrap();
            assert!(!r_downgrade.verified, "PQC downgrade MUST fail closed");
            assert!(r_downgrade.ed25519_valid);
            assert!(!r_downgrade.mldsa65_valid);
            assert_eq!(r_downgrade.spec_profile, SPEC_PROFILE_UNVERIFIED);
            assert!(r_downgrade.errors.iter().any(|e| e.contains("downgrade")));

            // 2. Unauthorized verificationMethod (present in verificationMethod, NOT in assertionMethod)
            let did_unauth_ml = build_did_doc(did, &ed_mb, Some(&ml_mb), false, false);
            let vc_hybrid = sign_vc_v2(
                &unsecured,
                did,
                &ed_sk,
                Some(&ml_sk),
                "2026-10-14T04:06:10Z",
            );
            let r_unauth: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
                &vc_hybrid.to_string(),
                &did_unauth_ml.to_string(),
            ))
            .unwrap();
            assert!(!r_unauth.verified, "Unauthorized VM MUST fail");
            assert!(r_unauth
                .errors
                .iter()
                .any(|e| e.contains("not authorized in DID assertionMethod")));

            // 3. Duplicate cryptosuite proof (two eddsa-jcs-2022 proofs)
            let mut vc_dup = vc_hybrid.clone();
            let dup_ed = vc_dup["proof"][0].clone();
            vc_dup["proof"].as_array_mut().unwrap().push(dup_ed);
            let r_dup: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
                &vc_dup.to_string(),
                &did_with_pqc.to_string(),
            ))
            .unwrap();
            assert!(!r_dup.verified, "Duplicate cryptosuite MUST fail");
            assert!(r_dup.errors.iter().any(|e| e.contains("Duplicate Ed25519")));
        });
    }

    #[test]
    fn test_adversarial_weak_ed25519_and_bad_mldsa65_prefix() {
        run_with_large_stack(|| {
            // 1. Weak Ed25519 public keys (identity point + small-order torsion point) MUST fail
            let mut identity_point = [0u8; 32];
            identity_point[0] = 1;
            let mut weak_mb_buf = vec![0xed, 0x01];
            weak_mb_buf.extend_from_slice(&identity_point);
            let weak_mb = multibase::encode(multibase::Base::Base58Btc, &weak_mb_buf);
            assert!(
                extract_ed25519_key_from_multibase(&weak_mb).is_err(),
                "Ed25519 identity point MUST be rejected"
            );

            let zero_point_hex = "00".repeat(32);
            assert!(
                extract_ed25519_key_from_hex(&zero_point_hex).is_err(),
                "Ed25519 zero torsion point MUST be rejected"
            );

            // 2. ML-DSA-65 blind suffix slicing attack: wrong 2-byte prefix [0x00, 0x00] or extra leading bytes
            let (ml_pk, _) = ephemeral_mldsa65();
            let raw_pk: [u8; 1952] = ml_pk.into_bytes();

            let mut bad_prefix = vec![0x00, 0x00];
            bad_prefix.extend_from_slice(&raw_pk);
            let bad_prefix_mb = multibase::encode(multibase::Base::Base58Btc, &bad_prefix);
            assert!(
                extract_mldsa65_key_from_multibase(&bad_prefix_mb).is_err(),
                "Wrong multicodec prefix [0x00, 0x00] MUST be rejected"
            );

            let mut extra_leading = vec![0xae, 0x24, 0xff];
            extra_leading.extend_from_slice(&raw_pk);
            let extra_leading_mb = multibase::encode(multibase::Base::Base58Btc, &extra_leading);
            assert!(
                extract_mldsa65_key_from_multibase(&extra_leading_mb).is_err(),
                "1955-byte payload with extra leading byte MUST be rejected"
            );

            // Valid [0xae, 0x24] + 1952B and raw 1952B MUST pass
            let mut good_prefix = vec![0xae, 0x24];
            good_prefix.extend_from_slice(&raw_pk);
            let good_prefix_mb = multibase::encode(multibase::Base::Base58Btc, &good_prefix);
            assert!(extract_mldsa65_key_from_multibase(&good_prefix_mb).is_ok());

            let good_raw_mb = multibase::encode(multibase::Base::Base58Btc, raw_pk);
            assert!(extract_mldsa65_key_from_multibase(&good_raw_mb).is_ok());
        });
    }

    #[test]
    fn test_legacy_v1_fallback_compat() {
        run_with_large_stack(|| {
            let did = "did:web:issuer.example:edu";
            let ed_sk = ephemeral_ed25519();
            let (ml_pk, ml_sk) = ephemeral_mldsa65();
            let ed_mb = encode_ed25519_multikey(&ed_sk);
            let ml_mb = encode_mldsa65_multikey(&ml_pk, false);
            let did_doc = build_did_doc(did, &ed_mb, Some(&ml_mb), true, false);

            let unsecured = build_ob3_unsecured_vc(did);
            let legacy_vc =
                sign_vc_legacy_v1(&unsecured, did, &ed_sk, &ml_sk, "2026-10-14T04:06:10Z");

            let res: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
                &legacy_vc.to_string(),
                &did_doc.to_string(),
            ))
            .unwrap();
            assert!(res.verified, "Legacy v1 VC MUST verify: {:?}", res.errors);
            assert!(res.ed25519_valid);
            assert!(res.mldsa65_valid);
            assert_eq!(res.spec_profile, SPEC_PROFILE_LEGACY_V1);
            assert!(res.errors.is_empty());
        });
    }
}
