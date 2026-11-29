/// Zero-dependency strict ISO-8601 / RFC 3339 dateTimeStamp parser & temporal validator.
///
/// Supports `YYYY-MM-DDTHH:MM:SS[.f{1..9}](Z|+HH:MM|-HH:MM)` and converts to
/// exact UTC nanoseconds since the Unix epoch (`1970-01-01T00:00:00Z`).
fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-date conversion: days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, String> {
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err("Expected ASCII digit in ISO-8601 timestamp".to_string());
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u32))
            .ok_or_else(|| "Numeric overflow in ISO-8601 timestamp".to_string())?;
    }
    Ok(val)
}

/// Parse a strict ISO-8601 / RFC 3339 dateTimeStamp into UTC nanoseconds since Unix epoch.
pub fn parse_iso8601_utc_nanos(input: &str) -> Result<i128, String> {
    let s = input.trim();
    let bytes = s.as_bytes();
    // Minimum length: "YYYY-MM-DDTHH:MM:SSZ" = 20 bytes
    if bytes.len() < 20 {
        return Err(format!("ISO-8601 timestamp too short: '{}'", s));
    }

    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!(
            "Invalid ISO-8601 structure (expected YYYY-MM-DDTHH:MM:SS[...](Z|±HH:MM)): '{}'",
            s
        ));
    }

    let year = parse_ascii_digits(&bytes[0..4])? as i64;
    let month = parse_ascii_digits(&bytes[5..7])?;
    let day = parse_ascii_digits(&bytes[8..10])?;
    let hour = parse_ascii_digits(&bytes[11..13])?;
    let minute = parse_ascii_digits(&bytes[14..16])?;
    let second = parse_ascii_digits(&bytes[17..19])?;

    if !(1..=12).contains(&month) {
        return Err(format!("Invalid ISO-8601 month {} in '{}'", month, s));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(format!("Invalid ISO-8601 day {} in '{}'", day, s));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(format!("Invalid ISO-8601 time in '{}'", s));
    }

    let mut pos = 19usize;
    let mut nanos: i128 = 0;

    // Optional fractional seconds: .d+
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return Err(format!("Invalid ISO-8601 fractional seconds in '{}'", s));
        }
        let frac_val = parse_ascii_digits(&bytes[frac_start..pos])? as i128;
        let scale = 10i128.pow((9 - frac_len) as u32);
        nanos = frac_val * scale;
    }

    // Required timezone designator: 'Z' or ('+' | '-')HH:MM
    if pos >= bytes.len() {
        return Err(format!("Missing ISO-8601 timezone offset in '{}'", s));
    }

    let tz_offset_secs: i64 = match bytes[pos] {
        b'Z' | b'z' => {
            if pos + 1 != bytes.len() {
                return Err(format!(
                    "Unexpected trailing characters in ISO-8601 '{}'",
                    s
                ));
            }
            0
        }
        b'+' | b'-' => {
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return Err(format!("Invalid ISO-8601 timezone offset in '{}'", s));
            }
            let sign = if bytes[pos] == b'+' { 1i64 } else { -1i64 };
            let tz_h = parse_ascii_digits(&bytes[pos + 1..pos + 3])? as i64;
            let tz_m = parse_ascii_digits(&bytes[pos + 4..pos + 6])? as i64;
            if tz_h > 23 || tz_m > 59 {
                return Err(format!("Out-of-range ISO-8601 timezone offset in '{}'", s));
            }
            sign * (tz_h * 3600 + tz_m * 60)
        }
        _ => {
            return Err(format!("Invalid ISO-8601 timezone marker in '{}'", s));
        }
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days * 86_400 + (hour as i64) * 3_600 + (minute as i64) * 60 + (second as i64);
    let utc_secs = local_secs - tz_offset_secs;

    Ok((utc_secs as i128) * 1_000_000_000 + nanos)
}

/// Validate `validFrom` / `validUntil` temporal fields on a VC JSON object,
/// plus optional comparison against a caller-supplied `now_iso` timestamp.
pub fn validate_temporal_fields(vc: &serde_json::Value, now_iso: Option<&str>) -> Vec<String> {
    let mut errs = Vec::new();

    let valid_from_ts = match vc.get("validFrom") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) => match parse_iso8601_utc_nanos(s) {
                Ok(ts) => Some(ts),
                Err(e) => {
                    errs.push(format!("Invalid 'validFrom' timestamp: {}", e));
                    None
                }
            },
            None => {
                errs.push("Field 'validFrom' must be an ISO-8601 string".to_string());
                None
            }
        },
    };

    let valid_until_ts = match vc.get("validUntil") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) => match parse_iso8601_utc_nanos(s) {
                Ok(ts) => Some(ts),
                Err(e) => {
                    errs.push(format!("Invalid 'validUntil' timestamp: {}", e));
                    None
                }
            },
            None => {
                errs.push("Field 'validUntil' must be an ISO-8601 string".to_string());
                None
            }
        },
    };

    if let (Some(from_ts), Some(until_ts)) = (valid_from_ts, valid_until_ts) {
        if until_ts < from_ts {
            errs.push("Temporal violation: 'validUntil' is earlier than 'validFrom'".to_string());
        }
    }

    if let Some(now_str) = now_iso {
        match parse_iso8601_utc_nanos(now_str) {
            Ok(now_ts) => {
                if let Some(from_ts) = valid_from_ts {
                    if now_ts < from_ts {
                        errs.push("Temporal violation: credential is not yet valid ('validFrom' is in the future)".to_string());
                    }
                }
                if let Some(until_ts) = valid_until_ts {
                    if now_ts > until_ts {
                        errs.push(
                            "Temporal violation: credential has expired ('validUntil' has passed)"
                                .to_string(),
                        );
                    }
                }
            }
            Err(e) => {
                errs.push(format!(
                    "Invalid verification reference time 'now_iso': {}",
                    e
                ));
            }
        }
    }

    errs
}
