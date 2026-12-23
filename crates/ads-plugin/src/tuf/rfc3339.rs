//! Pure-Rust strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) timestamp parser and formatter.

use crate::tuf::types::TufError;

/// Parses a strict 20-byte UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix seconds
/// since `1970-01-01T00:00:00Z`.
pub fn parse_rfc3339_utc(input: &str) -> Result<u64, TufError> {
    let b = input.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(TufError::InvalidTimestamp(format!(
            "expected YYYY-MM-DDTHH:MM:SSZ, got '{input}'"
        )));
    }

    let year = parse_u32_digits(&b[0..4], input)?;
    let month = parse_u32_digits(&b[5..7], input)?;
    let day = parse_u32_digits(&b[8..10], input)?;
    let hour = parse_u32_digits(&b[11..13], input)?;
    let minute = parse_u32_digits(&b[14..16], input)?;
    let second = parse_u32_digits(&b[17..19], input)?;

    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(TufError::InvalidTimestamp(format!(
            "out-of-range UTC timestamp '{input}'"
        )));
    }

    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(TufError::InvalidTimestamp(format!(
            "invalid calendar date in '{input}'"
        )));
    }

    let days = days_from_civil(i64::from(year), month, day);
    let days_u64 = u64::try_from(days).map_err(|_| {
        TufError::InvalidTimestamp(format!("timestamp precedes Unix epoch: '{input}'"))
    })?;

    Ok(days_u64 * 86_400 + u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second))
}

/// Formats Unix seconds since `1970-01-01T00:00:00Z` as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn parse_u32_digits(slice: &[u8], full: &str) -> Result<u32, TufError> {
    let mut val = 0u32;
    for &ch in slice {
        if !ch.is_ascii_digit() {
            return Err(TufError::InvalidTimestamp(format!(
                "non-digit byte in '{full}'"
            )));
        }
        val = val * 10 + u32::from(ch - b'0');
    }
    Ok(val)
}

const fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: u32, month: u32) -> u32 {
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

/// Howard Hinnant's civil-to-days algorithm relative to `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`], returning `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m, d)
}
