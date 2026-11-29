use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as FipsSigner};
use flate2::write::GzEncoder;
use flate2::Compression;
use kamayuq_verifier::{
    canonicalize_payload_internal, canonicalize_unsecured_vc, compute_di_v2_hash_data,
    decode_hex_strict, decode_multibase_strict, encode_bitstring_status_internal,
    extract_ed25519_key_from_hex, extract_ed25519_key_from_multibase,
    extract_mldsa65_key_from_multibase, inspect_credential_prefix, parse_iso8601_utc_nanos,
    validate_serial_checksum, verify_bitstring_status_internal, verify_credential_signature,
    verify_hybrid_vc, verify_hybrid_vc_at, HybridVcVerificationResult,
    BITSTRING_MAX_DECOMPRESSED_BYTES, BITSTRING_MIN_BITS, ED25519_MULTICODEC_PREFIX,
    MLDSA65_MULTICODEC_PREFIX, OB_V3_CONTEXT, SPEC_PROFILE_LEGACY_V1, SPEC_PROFILE_UNVERIFIED,
    SPEC_PROFILE_V2, VC_V2_CONTEXT,
};
use serde_json::{json, Value};
use std::io::Write;

fn run_with_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(f)
        .expect("Failed to spawn large-stack integration test thread");
    handle
        .join()
        .expect("Large-stack integration test panicked");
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

fn crockford_checksum_char(payload: &str) -> char {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const WEIGHTS: &[usize] = &[3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    let mut total = 0usize;
    for (idx, ch) in payload.chars().enumerate() {
        let val = ALPHABET
            .iter()
            .position(|&b| b as char == ch)
            .unwrap_or((ch as usize) % 32);
        total += val * WEIGHTS[idx % WEIGHTS.len()];
    }
    ALPHABET[total % 32] as char
}

fn build_synthetic_did(
    did: &str,
    ed_vm_id_frag: &str,
    ed_mb: &str,
    ml_vm_id_frag: Option<&str>,
    ml_mb: Option<&str>,
    authorize_ml: bool,
    relative_assertions: bool,
) -> Value {
    let ed_full = format!("{}#{}", did, ed_vm_id_frag);
    let mut vms = vec![json!({
        "id": ed_full,
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": ed_mb
    })];
    let mut assertions = vec![json!(if relative_assertions {
        format!("#{}", ed_vm_id_frag)
    } else {
        ed_full.clone()
    })];

    if let (Some(frag), Some(mb)) = (ml_vm_id_frag, ml_mb) {
        let ml_full = format!("{}#{}", did, frag);
        vms.push(json!({
            "id": ml_full,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": mb
        }));
        if authorize_ml {
            assertions.push(json!(if relative_assertions {
                format!("#{}", frag)
            } else {
                ml_full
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

fn build_synthetic_ob3_vc(did: &str, valid_from: &str, valid_until: &str) -> Value {
    json!({
        "@context": [
            VC_V2_CONTEXT,
            OB_V3_CONTEXT
        ],
        "id": "urn:uuid:11111111-2222-4333-8444-555555555555",
        "type": ["VerifiableCredential", "OpenBadgeCredential"],
        "issuer": {
            "id": did,
            "type": ["Profile"],
            "name": "Synthetic Verifier Reference Institute"
        },
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": {
            "id": "urn:example:subject:synthetic-01",
            "type": ["AchievementSubject"],
            "name": "Synthetic Holder",
            "achievement": {
                "id": "urn:example:achievement:KWS-2026-ABCD-EFG2",
                "type": ["Achievement"],
                "name": "Hybrid Post-Quantum Verification Standard"
            }
        }
    })
}

fn sign_hybrid_di_v2(
    unsecured: &Value,
    ed_vm_id: &str,
    ed_sk: &SigningKey,
    ml_pair: Option<(&str, &ml_dsa_65::PrivateKey)>,
    created: &str,
) -> Value {
    let (_, doc_hash, canonical_hash) =
        canonicalize_unsecured_vc(unsecured).expect("canonicalize failed");

    let mut proofs = Vec::new();
    let mut ed_proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": created,
        "verificationMethod": ed_vm_id,
        "proofPurpose": "assertionMethod"
    });
    let ed_hash_data = compute_di_v2_hash_data(&doc_hash, &ed_proof).unwrap();
    let ed_sig = ed_sk.sign(&ed_hash_data);
    ed_proof["proofValue"] = json!(multibase::encode(
        multibase::Base::Base58Btc,
        ed_sig.to_bytes()
    ));
    proofs.push(ed_proof);

    if let Some((ml_vm_id, ml_sk)) = ml_pair {
        let mut ml_proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "mldsa65-jcs-2024",
            "created": created,
            "verificationMethod": ml_vm_id,
            "proofPurpose": "assertionMethod"
        });
        let ml_hash_data = compute_di_v2_hash_data(&doc_hash, &ml_proof).unwrap();
        let ml_sig: [u8; 3309] = ml_sk
            .try_sign(&ml_hash_data, &[])
            .expect("ML-DSA-65 signing failed");
        ml_proof["proofValue"] = json!(multibase::encode(multibase::Base::Base58Btc, ml_sig));
        proofs.push(ml_proof);
    }

    let mut signed = unsecured.clone();
    signed["canonicalHash"] = json!(canonical_hash);
    signed["proof"] = Value::Array(proofs);
    signed
}

#[test]
fn vector_1_w3c_vc_2_0_temporal_bounds() {
    run_with_large_stack(|| {
        let did = "did:web:verifier-test.example:edu";
        let ed_sk = ephemeral_ed25519();
        let (ml_pk, ml_sk) = ephemeral_mldsa65();
        let did_doc = build_synthetic_did(
            did,
            "key-ed25519",
            &encode_ed25519_multikey(&ed_sk),
            Some("key-mldsa65"),
            Some(&encode_mldsa65_multikey(&ml_pk, true)),
            true,
            false,
        );

        let unsecured =
            build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2028-06-01T00:00:00-05:00");
        let vc = sign_hybrid_di_v2(
            &unsecured,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );

        // Within validity window
        let ok: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc_at(
            &vc.to_string(),
            &did_doc.to_string(),
            "2027-01-15T12:30:00.123456Z",
        ))
        .unwrap();
        assert!(ok.verified, "In-window VC must verify: {:?}", ok.errors);
        assert_eq!(ok.spec_profile, SPEC_PROFILE_V2);

        // Before validFrom
        let too_early: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc_at(
            &vc.to_string(),
            &did_doc.to_string(),
            "2026-05-31T23:59:59Z",
        ))
        .unwrap();
        assert!(!too_early.verified);
        assert_eq!(too_early.spec_profile, SPEC_PROFILE_UNVERIFIED);
        assert!(too_early.errors.iter().any(|e| e.contains("not yet valid")));

        // After validUntil (2028-06-01T00:00:00-05:00 == 2028-06-01T05:00:00Z)
        let expired: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc_at(
            &vc.to_string(),
            &did_doc.to_string(),
            "2028-06-01T05:00:01Z",
        ))
        .unwrap();
        assert!(!expired.verified);
        assert_eq!(expired.spec_profile, SPEC_PROFILE_UNVERIFIED);
        assert!(expired.errors.iter().any(|e| e.contains("expired")));

        // Inverted validUntil < validFrom signed cleanly must still fail
        let inverted_unsecured =
            build_synthetic_ob3_vc(did, "2027-01-01T00:00:00Z", "2026-01-01T00:00:00Z");
        let inverted_vc = sign_hybrid_di_v2(
            &inverted_unsecured,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let inv_res: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &inverted_vc.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!inv_res.verified);
        assert!(inv_res.errors.iter().any(|e| e.contains("validUntil")));

        // ISO-8601 leap-day validation
        assert!(parse_iso8601_utc_nanos("2024-02-29T12:00:00Z").is_ok());
        assert!(parse_iso8601_utc_nanos("2025-02-29T12:00:00Z").is_err());
    });
}

#[test]
fn vector_2_open_badges_3_0_achievement_subject_schema() {
    run_with_large_stack(|| {
        let did = "did:web:verifier-test.example:edu";
        let ed_sk = ephemeral_ed25519();
        let (ml_pk, ml_sk) = ephemeral_mldsa65();
        let did_doc = build_synthetic_did(
            did,
            "key-ed25519",
            &encode_ed25519_multikey(&ed_sk),
            Some("key-mldsa65"),
            Some(&encode_mldsa65_multikey(&ml_pk, true)),
            true,
            false,
        );

        // Missing Open Badges 3.0 @context
        let mut missing_ob_ctx =
            build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        missing_ob_ctx["@context"] = json!([VC_V2_CONTEXT]);
        let signed_no_ctx = sign_hybrid_di_v2(
            &missing_ob_ctx,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let r1: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &signed_no_ctx.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!r1.verified);
        assert!(r1.errors.iter().any(|e| e.contains("Open Badges 3.0")));

        // Missing AchievementSubject type
        let mut bad_subject =
            build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        bad_subject["credentialSubject"]["type"] = json!(["Person"]);
        let signed_bad_subj = sign_hybrid_di_v2(
            &bad_subject,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let r2: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &signed_bad_subj.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!r2.verified);
        assert!(r2.errors.iter().any(|e| e.contains("AchievementSubject")));

        // Empty achievement.name
        let mut empty_name =
            build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        empty_name["credentialSubject"]["achievement"]["name"] = json!("   ");
        let signed_empty_name = sign_hybrid_di_v2(
            &empty_name,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let r3: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &signed_empty_name.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!r3.verified);
        assert!(r3.errors.iter().any(|e| e.contains("achievement.name")));
    });
}

#[test]
fn vector_3_did_web_assertion_method_strict_binding() {
    run_with_large_stack(|| {
        let did = "did:web:verifier-test.example:edu";
        let ed_sk = ephemeral_ed25519();
        let (ml_pk, ml_sk) = ephemeral_mldsa65();
        let ed_mb = encode_ed25519_multikey(&ed_sk);
        let ml_mb = encode_mldsa65_multikey(&ml_pk, true);

        let unsecured = build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        let vc = sign_hybrid_di_v2(
            &unsecured,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );

        // Relative #fragment assertionMethod entries resolve cleanly
        let did_relative = build_synthetic_did(
            did,
            "key-ed25519",
            &ed_mb,
            Some("key-mldsa65"),
            Some(&ml_mb),
            true,
            true,
        );
        let ok: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &vc.to_string(),
            &did_relative.to_string(),
        ))
        .unwrap();
        assert!(ok.verified, "Relative fragment assertionMethod must verify");

        // Key present in verificationMethod but NOT in assertionMethod must fail
        let did_unauth = build_synthetic_did(
            did,
            "key-ed25519",
            &ed_mb,
            Some("key-mldsa65"),
            Some(&ml_mb),
            false,
            false,
        );
        let unauth: HybridVcVerificationResult =
            serde_json::from_str(&verify_hybrid_vc(&vc.to_string(), &did_unauth.to_string()))
                .unwrap();
        assert!(!unauth.verified);
        assert!(unauth
            .errors
            .iter()
            .any(|e| e.contains("not authorized in DID assertionMethod")));

        // Wrong issuer DID in VC vs DID document id must fail
        let mut wrong_issuer = unsecured.clone();
        wrong_issuer["issuer"]["id"] = json!("did:web:rogue.example:edu");
        let vc_wrong_issuer = sign_hybrid_di_v2(
            &wrong_issuer,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let mismatch: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &vc_wrong_issuer.to_string(),
            &did_relative.to_string(),
        ))
        .unwrap();
        assert!(!mismatch.verified);
        assert!(mismatch.errors.iter().any(|e| e.contains("does not match")));

        // Wrong proofPurpose ("authentication" instead of "assertionMethod") must fail
        let mut wrong_purpose = vc.clone();
        wrong_purpose["proof"][0]["proofPurpose"] = json!("authentication");
        let purpose_res: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &wrong_purpose.to_string(),
            &did_relative.to_string(),
        ))
        .unwrap();
        assert!(!purpose_res.verified);
        assert!(purpose_res
            .errors
            .iter()
            .any(|e| e.contains("Invalid proofPurpose")));
    });
}

#[test]
fn vector_4_ed25519_strict_weak_rejection_and_mldsa65_pqc_downgrade_defense() {
    run_with_large_stack(|| {
        let did = "did:web:verifier-test.example:edu";
        let ed_sk = ephemeral_ed25519();
        let (ml_pk, ml_sk) = ephemeral_mldsa65();
        let ed_mb = encode_ed25519_multikey(&ed_sk);

        // 1. PQC Downgrade Defense even when ML-DSA-65 key uses generic ID "#key-2"
        // (detected via 1954-byte [0xae, 0x24] payload, not just ID substring)
        let ml_mb_prefixed = encode_mldsa65_multikey(&ml_pk, true);
        let did_generic_id = build_synthetic_did(
            did,
            "key-1",
            &ed_mb,
            Some("key-2"),
            Some(&ml_mb_prefixed),
            true,
            false,
        );
        let unsecured = build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        let vc_ed_only = sign_hybrid_di_v2(
            &unsecured,
            &format!("{}#key-1", did),
            &ed_sk,
            None,
            "2026-06-01T00:00:00Z",
        );
        let downgraded: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &vc_ed_only.to_string(),
            &did_generic_id.to_string(),
        ))
        .unwrap();
        assert!(!downgraded.verified, "PQC downgrade MUST fail closed");
        assert!(downgraded.ed25519_valid);
        assert!(!downgraded.mldsa65_valid);
        assert_eq!(downgraded.spec_profile, SPEC_PROFILE_UNVERIFIED);
        assert!(downgraded.errors.iter().any(|e| e.contains("downgrade")));

        // 2. Both raw 1952B and prefixed 1954B ML-DSA-65 formats verify when both proofs present
        let vc_hybrid = sign_hybrid_di_v2(
            &unsecured,
            &format!("{}#key-1", did),
            &ed_sk,
            Some((&format!("{}#key-2", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );
        let did_raw_ml = build_synthetic_did(
            did,
            "key-1",
            &ed_mb,
            Some("key-2"),
            Some(&encode_mldsa65_multikey(&ml_pk, false)),
            true,
            false,
        );
        for d in [&did_generic_id, &did_raw_ml] {
            let ok: HybridVcVerificationResult =
                serde_json::from_str(&verify_hybrid_vc(&vc_hybrid.to_string(), &d.to_string()))
                    .unwrap();
            assert!(ok.verified, "Hybrid verification failed: {:?}", ok.errors);
            assert!(ok.ed25519_valid && ok.mldsa65_valid);
        }

        // 3. Weak Ed25519 small-order keys rejected
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let mut weak_buf = vec![0xed, 0x01];
        weak_buf.extend_from_slice(&identity_point);
        let weak_mb = multibase::encode(multibase::Base::Base58Btc, &weak_buf);
        assert!(extract_ed25519_key_from_multibase(&weak_mb).is_err());
        assert!(extract_ed25519_key_from_hex(&"00".repeat(32)).is_err());
        assert!(!verify_credential_signature(
            &weak_mb,
            "synthetic-payload",
            &"00".repeat(64)
        ));

        // 4. ML-DSA-65 blind suffix slicing defense
        let raw_ml: [u8; 1952] = ml_pk.into_bytes();
        let mut bad_prefix = vec![0x00, 0x00];
        bad_prefix.extend_from_slice(&raw_ml);
        assert!(extract_mldsa65_key_from_multibase(&multibase::encode(
            multibase::Base::Base58Btc,
            &bad_prefix
        ))
        .is_err());

        // 5. Mixed v1 + v2 hybrid proofs rejected
        let (canonical_bytes, _, _) = canonicalize_unsecured_vc(&unsecured).unwrap();
        let legacy_ed_sig = ed_sk.sign(&canonical_bytes);
        let mut mixed_vc = vc_hybrid.clone();
        mixed_vc["proof"][0]["proofValue"] = json!(multibase::encode(
            multibase::Base::Base58Btc,
            legacy_ed_sig.to_bytes()
        ));
        let mixed_res: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &mixed_vc.to_string(),
            &did_generic_id.to_string(),
        ))
        .unwrap();
        assert!(!mixed_res.verified);
        assert!(mixed_res
            .errors
            .iter()
            .any(|e| e.contains("Mixed signature profiles")));

        // 6. Clean legacy v1 hybrid proofs still verify under SPEC_PROFILE_LEGACY_V1
        let legacy_ml_sig: [u8; 3309] = ml_sk.try_sign(&canonical_bytes, &[]).unwrap();
        mixed_vc["proof"][1]["proofValue"] =
            json!(multibase::encode(multibase::Base::Base58Btc, legacy_ml_sig));
        let legacy_res: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &mixed_vc.to_string(),
            &did_generic_id.to_string(),
        ))
        .unwrap();
        assert!(legacy_res.verified);
        assert_eq!(legacy_res.spec_profile, SPEC_PROFILE_LEGACY_V1);
    });
}

#[test]
fn vector_5_jsonld_rfc8785_jcs_and_proof_options_tamper_resistance() {
    run_with_large_stack(|| {
        // RFC 8785 UTF-16 code unit ordering + number normalization + stripping top-level proof/canonicalHash
        let raw = r#"{"\uE000":1,"\uD834\uDD1E":2,"\uD7FF":3,"b":-0.0,"a":1.0,"proof":{"x":1},"canonicalHash":"deadbeef"}"#;
        let canon = canonicalize_payload_internal(raw).expect("JCS failed");
        assert_eq!(
            canon,
            "{\"a\":1,\"b\":0,\"\u{D7FF}\":3,\"\u{1D11E}\":2,\"\u{E000}\":1}"
        );

        // Strict decoder isolation
        assert!(decode_hex_strict("z6MkpEgwSV8Ygbry2kW7iMw5WuFBDViJMDtXVHZ5y7HkXRKQ").is_err());
        assert!(decode_multibase_strict(&"ab".repeat(32)).is_err());

        let did = "did:web:verifier-test.example:edu";
        let ed_sk = ephemeral_ed25519();
        let (ml_pk, ml_sk) = ephemeral_mldsa65();
        let did_doc = build_synthetic_did(
            did,
            "key-ed25519",
            &encode_ed25519_multikey(&ed_sk),
            Some("key-mldsa65"),
            Some(&encode_mldsa65_multikey(&ml_pk, true)),
            true,
            false,
        );

        let unsecured = build_synthetic_ob3_vc(did, "2026-06-01T00:00:00Z", "2030-06-01T00:00:00Z");
        let signed = sign_hybrid_di_v2(
            &unsecured,
            &format!("{}#key-ed25519", did),
            &ed_sk,
            Some((&format!("{}#key-mldsa65", did), &ml_sk)),
            "2026-06-01T00:00:00Z",
        );

        // @context tamper resistance
        let mut bad_ctx = signed.clone();
        bad_ctx["@context"]
            .as_array_mut()
            .unwrap()
            .push(json!("https://attacker.example/override.jsonld"));
        let r_ctx: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &bad_ctx.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!r_ctx.verified);
        assert!(!r_ctx.ed25519_valid && !r_ctx.mldsa65_valid);

        // proofOptions tamper resistance (inject extra field into ML-DSA-65 proofOptions)
        let mut bad_opts = signed.clone();
        bad_opts["proof"][1]["domain"] = json!("attacker.example");
        let r_opts: HybridVcVerificationResult = serde_json::from_str(&verify_hybrid_vc(
            &bad_opts.to_string(),
            &did_doc.to_string(),
        ))
        .unwrap();
        assert!(!r_opts.verified);
        assert!(!r_opts.mldsa65_valid);
    });
}

#[test]
fn vector_6_crockford_base32_and_bitstring_status_list_v1_0() {
    // 1. Crockford Base32 strict alphabet & checksum
    let chk = crockford_checksum_char("2026ABCD789");
    let valid_serial = format!("KWS-2026-ABCD-789{}", chk);
    assert!(validate_serial_checksum(&valid_serial));
    assert_eq!(inspect_credential_prefix(&valid_serial), "EDU");
    assert_eq!(inspect_credential_prefix("KWS-2026-PKR2-ABCD"), "EDU");

    // Single-character tamper breaks checksum
    let tampered_serial = format!("KWS-2026-ABCE-789{}", chk);
    assert!(!validate_serial_checksum(&tampered_serial));

    // Excluded ambiguous chars ('I', 'O', '0', '1') rejected even with matching checksum
    let bad_alpha_chk = crockford_checksum_char("2026O1I0ABC");
    assert!(!validate_serial_checksum(&format!(
        "KWS-2026-O1I0-ABC{}",
        bad_alpha_chk
    )));

    // Default build rejects legacy 3-segment codes
    #[cfg(not(feature = "kawsay-legacy-seeds"))]
    {
        assert!(!validate_serial_checksum("KMY-PKR-0042"));
        assert!(!validate_serial_checksum("KMY-EDU-0042"));
    }

    // 2. W3C Bitstring Status List v1.0 (16 KB / 131,072-bit minimum + 1 MiB zip-bomb cap)
    let encoded =
        encode_bitstring_status_internal(&[0, 7, 8, 15, 16, 1024, 131_071], 1).expect("encode ok");
    assert!(encoded.starts_with('u'));

    for &idx in &[0u32, 7, 8, 15, 16, 1024, 131_071] {
        assert!(verify_bitstring_status_internal(&encoded, idx).unwrap());
    }
    for &idx in &[1u32, 6, 9, 14, 17, 1023, 1025, 131_070] {
        assert!(!verify_bitstring_status_internal(&encoded, idx).unwrap());
    }
    assert!(verify_bitstring_status_internal(&encoded, 131_072).is_err());

    // 1 MiB zip-bomb DoS cap
    let bomb_raw = vec![0u8; BITSTRING_MAX_DECOMPRESSED_BYTES + 4096];
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&bomb_raw).unwrap();
    let bomb_encoded = multibase::encode(multibase::Base::Base64Url, gz.finish().unwrap());
    let err = verify_bitstring_status_internal(&bomb_encoded, 0).unwrap_err();
    assert!(err.contains("DoS protection"), "unexpected error: {}", err);

    // Ensure minimum herd-privacy bits constant matches W3C spec (131,072 bits = 16 KB)
    assert_eq!(BITSTRING_MIN_BITS, 131_072);
}
