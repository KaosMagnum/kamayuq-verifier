use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::{Read, Write};

/// Minimum W3C Bitstring Status List v1.0 size: 131,072 bits (16,384 bytes) for herd privacy.
pub const BITSTRING_MIN_BITS: u32 = 131_072;

/// Strict 1 MiB decompressed payload cap to defeat gzip decompression bombs.
pub const BITSTRING_MAX_DECOMPRESSED_BYTES: usize = 1_048_576;

/// Decode either a W3C `'u'`/`'U'`-prefixed multibase Base64URL string or a raw Base64URL string
/// (with optional valid trailing `'='` padding).
fn decode_bitstring_b64url(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty encodedList string".to_string());
    }

    if let Some(rest) = trimmed.strip_prefix('u') {
        if rest.is_empty() {
            return Err("Empty multibase Base64URL payload".to_string());
        }
        return multibase::Base::Base64Url
            .decode(rest)
            .map_err(|e| format!("Invalid multibase Base64URL ('u') encoding: {}", e));
    }

    if let Some(rest) = trimmed.strip_prefix('U') {
        if rest.is_empty() {
            return Err("Empty multibase Base64URLPad payload".to_string());
        }
        return multibase::Base::Base64UrlPad
            .decode(rest)
            .map_err(|e| format!("Invalid multibase Base64URLPad ('U') encoding: {}", e));
    }

    // Raw Base64URL (unpadded or validly padded)
    if trimmed.contains('=') {
        if !trimmed.len().is_multiple_of(4) {
            return Err("Invalid padded Base64URL length".to_string());
        }
        multibase::Base::Base64UrlPad
            .decode(trimmed)
            .map_err(|e| format!("Invalid raw padded Base64URL encoding: {}", e))
    } else {
        multibase::Base::Base64Url
            .decode(trimmed)
            .map_err(|e| format!("Invalid raw Base64URL encoding: {}", e))
    }
}

/// Pure-Rust W3C Bitstring Status List v1.0 verifier.
///
/// - Accepts W3C `'u'`-prefixed multibase Base64URL or raw Base64URL.
/// - Gzip decompresses with a strict 1 MiB (`1_048_576` bytes) DoS cap using `.take(1_048_577)`.
/// - Checks MSB-first bit at `index`: `(buf[index / 8] & (1 << (7 - (index % 8)))) != 0`.
/// - Returns `Ok(true)` if the bit is set (e.g. revoked/suspended), `Ok(false)` if clear (active).
/// - Rejects invalid encoding, corrupted/truncated gzip, decompression bombs, and out-of-bounds indices.
pub fn verify_bitstring_status_internal(
    encoded_list_b64url: &str,
    index: u32,
) -> Result<bool, String> {
    let compressed = decode_bitstring_b64url(encoded_list_b64url)?;
    if compressed.len() < 18 {
        return Err("Compressed gzip bitstring is too short/truncated".to_string());
    }

    let decoder = GzDecoder::new(compressed.as_slice());
    let mut decompressed = Vec::new();
    let mut limited = decoder.take((BITSTRING_MAX_DECOMPRESSED_BYTES as u64) + 1);
    limited
        .read_to_end(&mut decompressed)
        .map_err(|e| format!("Gzip decompression failed: {}", e))?;

    if decompressed.len() > BITSTRING_MAX_DECOMPRESSED_BYTES {
        return Err(format!(
            "Bitstring status list exceeds maximum decompressed cap of {} bytes (DoS protection)",
            BITSTRING_MAX_DECOMPRESSED_BYTES
        ));
    }

    if decompressed.is_empty() {
        return Err("Decompressed bitstring status list is empty".to_string());
    }

    let byte_idx = (index / 8) as usize;
    let bit_shift = 7 - (index % 8);
    if byte_idx >= decompressed.len() {
        return Err(format!(
            "Status list index {} out of bounds (available bits: {})",
            index,
            decompressed.len().saturating_mul(8)
        ));
    }

    Ok((decompressed[byte_idx] & (1u8 << bit_shift)) != 0)
}

/// Pure-Rust W3C Bitstring Status List v1.0 encoder.
///
/// - Enforces minimum `131_072` bits (`16_384` bytes) for herd privacy.
/// - Sets MSB-first bits for every index in `flagged_indices`.
/// - Gzip compresses and encodes as `'u'`-prefixed multibase Base64URL (unpadded).
pub fn encode_bitstring_status_internal(
    flagged_indices: &[u32],
    min_bits: u32,
) -> Result<String, String> {
    let max_needed_bits: u64 = flagged_indices
        .iter()
        .map(|&idx| (idx as u64) + 1)
        .max()
        .unwrap_or(0);

    let total_bits: u64 = (min_bits as u64)
        .max(BITSTRING_MIN_BITS as u64)
        .max(max_needed_bits);
    let byte_len: u64 = total_bits.div_ceil(8);

    if byte_len > BITSTRING_MAX_DECOMPRESSED_BYTES as u64 {
        return Err(format!(
            "Requested bitstring size ({} bytes) exceeds maximum limit of {} bytes",
            byte_len, BITSTRING_MAX_DECOMPRESSED_BYTES
        ));
    }

    let mut raw = vec![0u8; byte_len as usize];
    for &idx in flagged_indices {
        let byte_idx = (idx / 8) as usize;
        let bit_shift = 7 - (idx % 8);
        raw[byte_idx] |= 1u8 << bit_shift;
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&raw)
        .map_err(|e| format!("Gzip write failed: {}", e))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Gzip finalize failed: {}", e))?;

    Ok(multibase::encode(multibase::Base::Base64Url, &compressed))
}
