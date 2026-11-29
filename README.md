# `kamayuq-verifier`

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust & WASM](https://img.shields.io/badge/Rust-WASM%20%7C%20wasm--bindgen-orange.svg)](https://rustwasm.github.io/wasm-bindgen/)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.PENDING.svg)](https://doi.org/10.5281/zenodo.PENDING) *(DOI placeholder — minted automatically upon Release `v1.0.0` via `CITATION.cff`)*

> **Disclosure:** `kamayuq-verifier` is the standalone, zero-PII, open-source Rust and WebAssembly reference verifier for **Proyecto CHAKANA**. All test suites and verification vectors included in this repository are strictly synthetic and generated using ephemeral in-memory keys; no institutional signing keys, private seeds, or production credentials are included.

---

## 6-Standards Compliance Matrix

| Standard / Specification | Scope Enforced in `kamayuq-verifier` | Implementation |
| :--- | :--- | :--- |
| **W3C Verifiable Credentials Data Model 2.0** | `@context[0]` (`https://www.w3.org/ns/credentials/v2`), `VerifiableCredential` type, strict ISO-8601/RFC 3339 `validFrom` / `validUntil` UTC nanosecond bounds | [`src/lib.rs`](src/lib.rs), [`src/temporal.rs`](src/temporal.rs) |
| **W3C Data Integrity v2 (`eddsa-jcs-2022` + `mldsa65-jcs-2024`)** | 64-byte `SHA-256(JCS(proofOptions)) \|\| SHA-256(JCS(unsecuredDocument))` hash-data construction + explicit read-only `kawsay-jcs-v1-legacy` profile | [`src/lib.rs`](src/lib.rs) |
| **1EdTech Open Badges 3.0** | Context `https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json`, `OpenBadgeCredential`, `AchievementSubject`, `Achievement` (`id`, `name`, `type`) | [`src/lib.rs`](src/lib.rs) |
| **W3C DID Core 1.0 & `did:web`** | Strict `verificationMethod` lookup, `assertionMethod` authorization (full DID URL or relative `#fragment`), `issuer` DID binding, `proofPurpose == "assertionMethod"` | [`src/lib.rs`](src/lib.rs) |
| **Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65** | `ed25519-dalek` `verify_strict()` + `!is_weak()`, `fips204` ML-DSA-65 (`[0xae, 0x24]` + 1952B or raw 1952B, 3309B signature), fail-closed PQC downgrade defense | [`src/lib.rs`](src/lib.rs) |
| **JSON-LD 1.1 / RFC 8785 JCS, W3C Bitstring Status List v1.0 & Crockford Base32** | RFC 8785 deterministic canonicalization, `u`-multibase gzipped Bitstring (131,072-bit herd-privacy floor, MSB-first, 1 MiB zip-bomb cap), strict Crockford Base32 (`A-H, J-N, P-Z, 2-9`) | [`src/lib.rs`](src/lib.rs), [`src/bitstring.rs`](src/bitstring.rs) |

---

## Cryptographic Threat Model & Fail-Closed Guarantees

`kamayuq-verifier` is designed for untrusted client-side (browser WASM) and edge verification environments:

1. **PQC Downgrade Stripping Defense:** If a DID document authorizes an ML-DSA-65 key in `assertionMethod` (identified by key ID, `type`, or 1952/1954-byte multikey payload), stripping the `mldsa65-jcs-2024` proof from the credential **always fails closed** (`verified: false`, `spec_profile: "unverified"`), even if the Ed25519 proof is valid.
2. **Ed25519 Malleability & Small-Order Rejection:** Uses `VerifyingKey::verify_strict()` and explicitly rejects weak/small-order torsion points via `vk.is_weak()`.
3. **No Blind Suffix Slicing on ML-DSA-65 Keys:** Accepts **only** exact 1954-byte `[0xae, 0x24]`-prefixed W3C Multikey payloads or exact 1952-byte raw FIPS 204 public keys. Arbitrary prefix padding is rejected.
4. **Authorization & Replay Surface Hardening:** Rejects proofs referencing `verificationMethod` entries not listed in `assertionMethod`, wrong `proofPurpose`, duplicate cryptosuites (`eddsa-jcs-2022` or `mldsa65-jcs-2024` appearing twice), or mixed v1/v2 hybrid proof profiles.
5. **`@context` and `proofOptions` Tamper Resistance:** Any post-signing modification to `@context`, `credentialSubject`, `proof.created`, or other `proofOptions` invalidates the 64-byte Data Integrity v2 digest.
6. **Gzip Decompression Bomb Protection:** W3C Bitstring Status List v1.0 decoding wraps `flate2::read::GzDecoder` with `.take(1_048_577)` to enforce a hard **1 MiB** (`1_048_576` bytes) decompressed ceiling before bit inspection.
7. **Strict Decoder Isolation:** `decode_hex_strict` and `decode_multibase_strict` never silently fall back across encodings.

---

## Architecture Overview

```text
kamayuq-verifier/
├── Cargo.toml                     # Standalone crate (default = []; optional kawsay-legacy-seeds)
├── src/
│   ├── lib.rs                     # Hybrid DI v2 + ML-DSA-65 + Ed25519 + OB 3.0 + DID + Crockford core & WASM bindings
│   ├── bitstring.rs               # W3C Bitstring Status List v1.0 gzip/multibase encoder & 1 MiB DoS-capped verifier
│   └── temporal.rs                # Zero-dependency strict ISO-8601 / RFC 3339 UTC nanosecond parser & validator
├── tests/
│   └── six_standards_vectors.rs   # Synthetic end-to-end positive & adversarial 6-standard integration vectors
└── .github/workflows/ci.yml       # Cross-platform CI (ubuntu-latest & windows-latest): fmt, clippy, test, wasm-pack
```

- **Optional Feature `kawsay-legacy-seeds`:** Disabled by default (`default = []`). When enabled, `validate_serial_checksum` additionally accepts legacy 3-segment `KMY-[DOM]-NNNN` format codes for backwards compatibility without embedding any institutional seed strings.

---

## Quickstart

### Rust (Local Gate)

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

```rust
use kamayuq_verifier::{verify_hybrid_vc_at, HybridVcVerificationResult};

let result_json = verify_hybrid_vc_at(vc_json, did_doc_json, "2026-11-29T12:00:00Z");
let parsed: HybridVcVerificationResult = serde_json::from_str(&result_json)?;
assert!(parsed.verified);
assert!(parsed.ed25519_valid && parsed.mldsa65_valid);
```

### WebAssembly (`wasm-pack`)

```bash
rustup target add wasm32-unknown-unknown
wasm-pack build --target web
```

```javascript
import init, {
  verify_hybrid_vc_at,
  verify_bitstring_status,
  validate_serial_checksum,
} from "./pkg/kamayuq_verifier.js";

await init();
const res = JSON.parse(verify_hybrid_vc_at(vcJson, didDocJson, new Date().toISOString()));
const revoked = verify_bitstring_status(encodedStatusList, 42);
const validSerial = validate_serial_checksum(serialCode);
```

---

## Citation & License

If you use `kamayuq-verifier` in academic or technical work, please cite it using the metadata in [`CITATION.cff`](CITATION.cff).

Licensed under the [MIT License](LICENSE).
