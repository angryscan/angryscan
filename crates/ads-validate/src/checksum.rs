//! Zero-allocation checksum and cryptographic structure validators.

use sha2::{Digest, Sha256};

use crate::Verdict;

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const DAMM_TABLE: [[u8; 10]; 10] = [
    [0, 3, 1, 7, 5, 9, 8, 6, 4, 2],
    [7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
    [4, 2, 0, 6, 8, 7, 1, 3, 5, 9],
    [1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
    [6, 1, 2, 3, 0, 4, 5, 9, 7, 8],
    [3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
    [5, 8, 6, 9, 7, 2, 0, 1, 3, 4],
    [8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
    [9, 4, 3, 8, 6, 1, 7, 2, 0, 5],
    [2, 5, 8, 1, 4, 3, 6, 7, 9, 0],
];

const BASE58_LUT: [u8; 128] = {
    let mut lut = [u8::MAX; 128];
    let alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut i = 0u8;
    while (i as usize) < alphabet.len() {
        lut[alphabet[i as usize] as usize] = i;
        i += 1;
    }
    lut
};

const BECH32_LUT: [u8; 128] = {
    let mut lut = [u8::MAX; 128];
    let alphabet = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut i = 0u8;
    while (i as usize) < alphabet.len() {
        lut[alphabet[i as usize] as usize] = i;
        i += 1;
    }
    lut
};

const BECH32_GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// Validates a modulo-10 Luhn sequence of ASCII digits.
#[must_use]
pub fn validate_luhn(input: &[u8]) -> Verdict {
    if input.len() < 2 || !input.iter().all(u8::is_ascii_digit) {
        return Verdict::Fail;
    }

    let mut sum = 0u32;
    for (idx, &b) in input.iter().rev().enumerate() {
        let mut digit = b - b'0';
        if idx % 2 == 1 {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += u32::from(digit);
    }

    if sum % 10 == 0 {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates a weighted modulo check digit over ASCII digits.
#[must_use]
pub fn validate_weighted_mod(
    input: &[u8],
    weights: &[i32],
    modulus: u32,
    secondary_mod: Option<u32>,
    check_digit_index: usize,
) -> Verdict {
    if weights.is_empty()
        || modulus == 0
        || secondary_mod == Some(0)
        || input.len() < weights.len()
        || check_digit_index >= input.len()
        || !input.iter().all(u8::is_ascii_digit)
    {
        return Verdict::Fail;
    }

    let mut sum = 0i64;
    for (&b, &w) in input.iter().zip(weights.iter()) {
        let d = i64::from(b - b'0');
        let Some(term) = d.checked_mul(i64::from(w)) else {
            return Verdict::Fail;
        };
        let Some(next) = sum.checked_add(term) else {
            return Verdict::Fail;
        };
        sum = next;
    }

    let mut rem = sum.rem_euclid(i64::from(modulus));
    if let Some(m2) = secondary_mod {
        rem %= i64::from(m2);
    }

    let expected = i64::from(input[check_digit_index] - b'0');
    if rem == expected {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates an IBAN using ISO 7064 Mod 97-10.
#[must_use]
pub fn validate_mod97(input: &[u8]) -> Verdict {
    if !(15..=34).contains(&input.len()) {
        return Verdict::Fail;
    }
    if !input[0].is_ascii_alphabetic()
        || !input[1].is_ascii_alphabetic()
        || !input[2].is_ascii_digit()
        || !input[3].is_ascii_digit()
        || !input[4..].iter().all(u8::is_ascii_alphanumeric)
    {
        return Verdict::Fail;
    }

    let mut rem = 0u32;
    for &b in input[4..].iter().chain(&input[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b.to_ascii_uppercase() - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }

    if rem == 1 {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates an ASCII digit sequence using the Verhoeff dihedral algorithm.
#[must_use]
pub fn validate_verhoeff(input: &[u8]) -> Verdict {
    if input.len() < 2 || !input.iter().all(u8::is_ascii_digit) {
        return Verdict::Fail;
    }

    let mut c = 0u8;
    for (idx, &b) in input.iter().rev().enumerate() {
        let d = usize::from(b - b'0');
        let p = usize::from(VERHOEFF_P[idx % 8][d]);
        c = VERHOEFF_D[usize::from(c)][p];
    }

    if c == 0 { Verdict::Pass } else { Verdict::Fail }
}

/// Validates an ASCII digit sequence using the Damm order-10 quasigroup algorithm.
#[must_use]
pub fn validate_damm(input: &[u8]) -> Verdict {
    if input.len() < 2 || !input.iter().all(u8::is_ascii_digit) {
        return Verdict::Fail;
    }

    let mut interim = 0u8;
    for &b in input {
        interim = DAMM_TABLE[usize::from(interim)][usize::from(b - b'0')];
    }

    if interim == 0 {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates a `Base58Check` payload via double-SHA-256 4-byte checksum.
#[must_use]
pub fn validate_base58check(input: &[u8]) -> Verdict {
    const BUF_CAP: usize = 128;
    if input.is_empty() {
        return Verdict::Fail;
    }

    let mut buf = [0u8; BUF_CAP];
    let mut leading_ones = 0usize;
    let mut in_leading_ones = true;

    for &b in input {
        if !b.is_ascii() {
            return Verdict::Fail;
        }
        let val = BASE58_LUT[usize::from(b)];
        if val == u8::MAX {
            return Verdict::Fail;
        }
        if in_leading_ones && b == b'1' {
            leading_ones += 1;
            continue;
        }
        in_leading_ones = false;

        let mut carry = u32::from(val);
        for slot in buf.iter_mut().rev() {
            carry += 58 * u32::from(*slot);
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Verdict::Fail;
        }
    }

    let first_nonzero = buf.iter().position(|&b| b != 0).unwrap_or(BUF_CAP);
    if leading_ones > first_nonzero {
        return Verdict::Fail;
    }
    let decoded = &buf[first_nonzero - leading_ones..];
    if decoded.len() < 5 {
        return Verdict::Fail;
    }

    let (payload, checksum) = decoded.split_at(decoded.len() - 4);
    let first_hash = Sha256::digest(payload);
    let double_hash = Sha256::digest(first_hash);
    if &double_hash[..4] == checksum {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

#[inline]
fn bech32_polymod_step(chk: &mut u32, val: u32) {
    let top = *chk >> 25;
    *chk = ((*chk & 0x01ff_ffff) << 5) ^ val;
    for (idx, &gen_val) in BECH32_GEN.iter().enumerate() {
        if ((top >> idx) & 1) != 0 {
            *chk ^= gen_val;
        }
    }
}

/// Validates a Bech32 or Bech32m string per BIP-173 / BIP-350.
#[must_use]
pub fn validate_bech32(input: &[u8]) -> Verdict {
    if input.len() < 8 {
        return Verdict::Fail;
    }

    let mut has_upper = false;
    let mut has_lower = false;
    for &b in input {
        if !(33..=126).contains(&b) {
            return Verdict::Fail;
        }
        has_upper |= b.is_ascii_uppercase();
        has_lower |= b.is_ascii_lowercase();
    }
    if has_upper && has_lower {
        return Verdict::Fail;
    }

    let Some(sep) = input.iter().rposition(|&b| b == b'1') else {
        return Verdict::Fail;
    };
    if sep == 0 || input.len() - (sep + 1) < 6 {
        return Verdict::Fail;
    }

    let hrp = &input[..sep];
    let data = &input[sep + 1..];

    let mut chk = 1u32;
    for &b in hrp {
        bech32_polymod_step(&mut chk, u32::from(b.to_ascii_lowercase() >> 5));
    }
    bech32_polymod_step(&mut chk, 0);
    for &b in hrp {
        bech32_polymod_step(&mut chk, u32::from(b.to_ascii_lowercase() & 31));
    }

    for &b in data {
        let lower = b.to_ascii_lowercase();
        let val = BECH32_LUT[usize::from(lower)];
        if val == u8::MAX {
            return Verdict::Fail;
        }
        bech32_polymod_step(&mut chk, u32::from(val));
    }

    if chk == 1 || chk == BECH32M_CONST {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

struct DerTlvHeader {
    tag_bytes: usize,
    first_tag: u8,
    is_constructed: bool,
    val_start: usize,
    val_end: usize,
}

fn parse_der_tlv_header(slice: &[u8], base_offset: usize) -> Option<DerTlvHeader> {
    let first_tag = *slice.first()?;
    let is_constructed = (first_tag & 0x20) != 0;

    let mut tag_bytes = 1usize;
    if (first_tag & 0x1f) == 0x1f {
        let next = *slice.get(tag_bytes)?;
        if next == 0x80 || next < 31 {
            return None;
        }
        loop {
            let b = *slice.get(tag_bytes)?;
            tag_bytes += 1;
            if tag_bytes > 5 {
                return None;
            }
            if (b & 0x80) == 0 {
                break;
            }
        }
    }

    let len_first = *slice.get(tag_bytes)?;
    let (len_bytes, val_len) = if len_first < 0x80 {
        (1usize, usize::from(len_first))
    } else if len_first == 0x80 || len_first == 0xff {
        return None;
    } else {
        let num_octets = usize::from(len_first & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let octets = slice.get(tag_bytes + 1..tag_bytes + 1 + num_octets)?;
        if octets[0] == 0x00 {
            return None;
        }
        let mut len = 0usize;
        for &b in octets {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return None;
        }
        (1 + num_octets, len)
    };

    let val_start = base_offset.checked_add(tag_bytes + len_bytes)?;
    let val_end = val_start.checked_add(val_len)?;
    if val_end > base_offset + slice.len() {
        return None;
    }

    Some(DerTlvHeader {
        tag_bytes,
        first_tag,
        is_constructed,
        val_start,
        val_end,
    })
}

fn validate_der_primitive_value(tag: u8, value: &[u8]) -> bool {
    match tag {
        // BOOLEAN
        0x01 => value.len() == 1 && (value[0] == 0x00 || value[0] == 0xff),
        // INTEGER
        0x02 => {
            if value.is_empty() {
                return false;
            }
            if value.len() >= 2 {
                let first_two_non_minimal_pos = value[0] == 0x00 && (value[1] & 0x80) == 0;
                let first_two_non_minimal_neg = value[0] == 0xff && (value[1] & 0x80) != 0;
                if first_two_non_minimal_pos || first_two_non_minimal_neg {
                    return false;
                }
            }
            true
        }
        // BIT STRING
        0x03 => {
            !value.is_empty()
                && value[0] <= 7
                && (value.len() > 1 || value[0] == 0)
                && (value[value.len() - 1] & ((1u8 << value[0]) - 1)) == 0
        }
        // NULL
        0x05 => value.is_empty(),
        // OBJECT IDENTIFIER
        0x06 => {
            if value.is_empty() || (value[value.len() - 1] & 0x80) != 0 {
                return false;
            }
            let mut at_arc_start = true;
            for &b in value {
                if at_arc_start && b == 0x80 {
                    return false;
                }
                at_arc_start = (b & 0x80) == 0;
            }
            true
        }
        _ => true,
    }
}

/// Validates a DER-encoded ASN.1 key structure (root `0x30` SEQUENCE, canonical lengths, inner TLVs).
#[must_use]
pub fn validate_der_asn1_key(input: &[u8]) -> Verdict {
    const MAX_DEPTH: usize = 32;

    let Some(root) = parse_der_tlv_header(input, 0) else {
        return Verdict::Fail;
    };
    if root.tag_bytes != 1
        || root.first_tag != 0x30
        || root.val_end != input.len()
        || root.val_start == root.val_end
    {
        return Verdict::Fail;
    }

    let mut frames = [(0usize, 0usize); MAX_DEPTH];
    frames[0] = (root.val_end, 0);
    let mut depth = 1usize;
    let mut pos = root.val_start;

    while depth > 0 {
        let frame_end = frames[depth - 1].0;
        if pos == frame_end {
            if depth == 1 && frames[0].1 == 0 {
                return Verdict::Fail;
            }
            depth -= 1;
            continue;
        }
        if pos > frame_end {
            return Verdict::Fail;
        }

        let Some(hdr) = parse_der_tlv_header(&input[pos..frame_end], pos) else {
            return Verdict::Fail;
        };
        frames[depth - 1].1 += 1;

        if hdr.is_constructed {
            if depth >= MAX_DEPTH {
                return Verdict::Fail;
            }
            frames[depth] = (hdr.val_end, 0);
            depth += 1;
            pos = hdr.val_start;
        } else {
            if hdr.tag_bytes == 1
                && !validate_der_primitive_value(hdr.first_tag, &input[hdr.val_start..hdr.val_end])
            {
                return Verdict::Fail;
            }
            pos = hdr.val_end;
        }
    }

    Verdict::Pass
}
