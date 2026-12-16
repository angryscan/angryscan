//! Zero-allocation checksum and cryptographic structure validators.

use sha2::{Digest, Sha256};

use crate::{Base58Alphabet, BinTable, Crc16Variant, Verdict, WeightedCharMap};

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

const BASE58_BITCOIN_LUT: [u8; 128] =
    build_base58_lut(b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz");

const BASE58_RIPPLE_LUT: [u8; 128] =
    build_base58_lut(b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz");

const fn build_base58_lut(alphabet: &[u8; 58]) -> [u8; 128] {
    let mut lut = [u8::MAX; 128];
    let mut i = 0u8;
    while (i as usize) < alphabet.len() {
        lut[alphabet[i as usize] as usize] = i;
        i += 1;
    }
    lut
}

const CASHADDR_GEN: [u64; 5] = [
    0x98_f2bc_8e61,
    0x79_b76d_99e2,
    0xf3_3e5f_b3c4,
    0xae_2eab_e2a8,
    0x1e_4f43_e470,
];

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
    validate_luhn_with_prefix(input, None)
}

/// Validates a modulo-10 Luhn sequence with an optional ASCII digit prefix (e.g. `"80840"` for US NPI).
#[must_use]
pub fn validate_luhn_with_prefix(input: &[u8], prefix: Option<&str>) -> Verdict {
    let pfx = prefix.unwrap_or("");
    let total_len = pfx.len().saturating_add(input.len());
    if input.is_empty()
        || total_len < 2
        || !pfx.as_bytes().iter().all(u8::is_ascii_digit)
        || !input.iter().all(u8::is_ascii_digit)
    {
        return Verdict::Fail;
    }

    let mut sum = 0u32;
    for (idx, &b) in input
        .iter()
        .rev()
        .chain(pfx.as_bytes().iter().rev())
        .enumerate()
    {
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

#[inline]
const fn map_weighted_char(b: u8, char_map: WeightedCharMap) -> Option<i64> {
    match char_map {
        WeightedCharMap::Digits => {
            if b.is_ascii_digit() {
                Some((b - b'0') as i64)
            } else {
                None
            }
        }
        WeightedCharMap::Base36 => match b {
            b'0'..=b'9' => Some((b - b'0') as i64),
            b'A'..=b'Z' => Some((b - b'A' + 10) as i64),
            b'a'..=b'z' => Some((b - b'a' + 10) as i64),
            _ => None,
        },
        WeightedCharMap::Iso3779Vin => match b {
            b'0'..=b'9' => Some((b - b'0') as i64),
            b'A' | b'a' | b'J' | b'j' => Some(1),
            b'B' | b'b' | b'K' | b'k' | b'S' | b's' => Some(2),
            b'C' | b'c' | b'L' | b'l' | b'T' | b't' => Some(3),
            b'D' | b'd' | b'M' | b'm' | b'U' | b'u' => Some(4),
            b'E' | b'e' | b'N' | b'n' | b'V' | b'v' => Some(5),
            b'F' | b'f' | b'W' | b'w' => Some(6),
            b'G' | b'g' | b'P' | b'p' | b'X' | b'x' => Some(7),
            b'H' | b'h' | b'Y' | b'y' => Some(8),
            b'R' | b'r' | b'Z' | b'z' => Some(9),
            _ => None,
        },
    }
}

fn compute_weighted_sum(
    input: &[u8],
    weights: &[i32],
    char_map: WeightedCharMap,
    check_start: usize,
    check_end: usize,
) -> Option<i64> {
    let mut sum = 0i64;
    for (idx, (&b, &w)) in input.iter().zip(weights.iter()).enumerate() {
        if (check_start..check_end).contains(&idx) && w == 0 {
            continue;
        }
        let d = map_weighted_char(b, char_map)?;
        let term = d.checked_mul(i64::from(w))?;
        sum = sum.checked_add(term)?;
    }
    Some(sum)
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
    validate_weighted_mod_ext(
        input,
        weights,
        modulus,
        secondary_mod,
        check_digit_index,
        1,
        None,
        None,
        WeightedCharMap::Digits,
        None,
    )
}

/// Extended zero-allocation weighted modulo validator supporting multi-digit checks,
/// two-pass fallback weights (OKPO), custom character transliterations (VIN/Base36),
/// and check-character lookup alphabets (VIN/CN RIN).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn validate_weighted_mod_ext(
    input: &[u8],
    weights: &[i32],
    modulus: u32,
    secondary_mod: Option<u32>,
    check_digit_index: usize,
    check_len: u8,
    fallback_weights: Option<&[i32]>,
    fallback_trigger: Option<u32>,
    char_map: WeightedCharMap,
    check_alphabet: Option<&str>,
) -> Verdict {
    if weights.is_empty()
        || modulus == 0
        || secondary_mod == Some(0)
        || !(1..=2).contains(&check_len)
        || (check_len == 2 && check_alphabet.is_some())
    {
        return Verdict::Fail;
    }

    let Some(check_end) = check_digit_index.checked_add(usize::from(check_len)) else {
        return Verdict::Fail;
    };
    if input.len() < weights.len() || check_end > input.len() {
        return Verdict::Fail;
    }

    for (idx, &b) in input.iter().enumerate() {
        if !(check_digit_index..check_end).contains(&idx)
            && map_weighted_char(b, char_map).is_none()
        {
            return Verdict::Fail;
        }
    }

    let Some(sum) = compute_weighted_sum(input, weights, char_map, check_digit_index, check_end)
    else {
        return Verdict::Fail;
    };

    let mut rem = sum.rem_euclid(i64::from(modulus));
    if let Some(trigger) = fallback_trigger
        && rem >= i64::from(trigger)
    {
        let Some(fb_weights) = fallback_weights else {
            return Verdict::Fail;
        };
        if fb_weights.is_empty() || input.len() < fb_weights.len() {
            return Verdict::Fail;
        }
        let Some(fb_sum) =
            compute_weighted_sum(input, fb_weights, char_map, check_digit_index, check_end)
        else {
            return Verdict::Fail;
        };
        rem = fb_sum.rem_euclid(i64::from(modulus));
    }

    if let Some(m2) = secondary_mod {
        rem %= i64::from(m2);
    }

    if let Some(alpha) = check_alphabet {
        if !alpha.is_ascii() {
            return Verdict::Fail;
        }
        let Ok(rem_idx) = usize::try_from(rem) else {
            return Verdict::Fail;
        };
        let Some(&expected_b) = alpha.as_bytes().get(rem_idx) else {
            return Verdict::Fail;
        };
        if input[check_digit_index].eq_ignore_ascii_case(&expected_b) {
            Verdict::Pass
        } else {
            Verdict::Fail
        }
    } else if check_len == 1 {
        let b = input[check_digit_index];
        if !b.is_ascii_digit() {
            return Verdict::Fail;
        }
        if rem == i64::from(b - b'0') {
            Verdict::Pass
        } else {
            Verdict::Fail
        }
    } else {
        let b0 = input[check_digit_index];
        let b1 = input[check_digit_index + 1];
        if !b0.is_ascii_digit() || !b1.is_ascii_digit() {
            return Verdict::Fail;
        }
        let expected = i64::from(b0 - b'0') * 10 + i64::from(b1 - b'0');
        if rem == expected {
            Verdict::Pass
        } else {
            Verdict::Fail
        }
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

    validate_iso7064_mod97(input, 4, 1)
}

/// Validates an ASCII alphanumeric string via ISO 7064 Mod 97 with configurable prefix rotation.
#[must_use]
pub fn validate_iso7064_mod97(input: &[u8], rotate_prefix: u8, expected_rem: u8) -> Verdict {
    let rot = usize::from(rotate_prefix);
    if input.is_empty()
        || rot > input.len()
        || expected_rem >= 97
        || !input.iter().all(u8::is_ascii_alphanumeric)
    {
        return Verdict::Fail;
    }

    let mut rem = 0u32;
    for &b in input[rot..].iter().chain(&input[..rot]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b.to_ascii_uppercase() - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }

    if rem == u32::from(expected_rem) {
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

/// Validates a Bitcoin `Base58Check` payload via double-SHA-256 4-byte checksum.
#[must_use]
pub fn validate_base58check(input: &[u8]) -> Verdict {
    validate_base58check_with_alphabet(input, Base58Alphabet::Bitcoin)
}

/// Validates a `Base58Check` payload with the selected alphabet via double-SHA-256 4-byte checksum.
#[must_use]
pub fn validate_base58check_with_alphabet(input: &[u8], alphabet: Base58Alphabet) -> Verdict {
    const BUF_CAP: usize = 128;
    if input.is_empty() {
        return Verdict::Fail;
    }

    let (lut, zero_char) = match alphabet {
        Base58Alphabet::Bitcoin => (&BASE58_BITCOIN_LUT, b'1'),
        Base58Alphabet::Ripple => (&BASE58_RIPPLE_LUT, b'r'),
    };

    let mut buf = [0u8; BUF_CAP];
    let mut leading_zeros = 0usize;
    let mut in_leading_zeros = true;

    for &b in input {
        if !b.is_ascii() {
            return Verdict::Fail;
        }
        let val = lut[usize::from(b)];
        if val == u8::MAX {
            return Verdict::Fail;
        }
        if in_leading_zeros && b == zero_char {
            leading_zeros += 1;
            continue;
        }
        in_leading_zeros = false;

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
    if leading_zeros > first_nonzero {
        return Verdict::Fail;
    }
    let decoded = &buf[first_nonzero - leading_zeros..];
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
fn cashaddr_polymod_step(chk: &mut u64, val: u64) {
    let top = *chk >> 35;
    *chk = ((*chk & 0x07_ffff_ffff) << 5) ^ val;
    for (idx, &gen_val) in CASHADDR_GEN.iter().enumerate() {
        if ((top >> idx) & 1) != 0 {
            *chk ^= gen_val;
        }
    }
}

/// Validates a Bitcoin Cash `CashAddr` string using its 40-bit polymod checksum.
#[must_use]
pub fn validate_cashaddr(input: &[u8], default_prefix: Option<&str>) -> Verdict {
    if input.is_empty() {
        return Verdict::Fail;
    }

    let mut has_upper = false;
    let mut has_lower = false;
    let mut colon_pos = None;
    for (idx, &b) in input.iter().enumerate() {
        if !(33..=126).contains(&b) {
            return Verdict::Fail;
        }
        has_upper |= b.is_ascii_uppercase();
        has_lower |= b.is_ascii_lowercase();
        if b == b':' {
            if colon_pos.is_some() {
                return Verdict::Fail;
            }
            colon_pos = Some(idx);
        }
    }
    if has_upper && has_lower {
        return Verdict::Fail;
    }

    let (prefix, payload) = if let Some(pos) = colon_pos {
        if pos == 0 {
            return Verdict::Fail;
        }
        (&input[..pos], &input[pos + 1..])
    } else {
        let Some(pfx) = default_prefix.filter(|p| !p.is_empty()) else {
            return Verdict::Fail;
        };
        let pfx_bytes = pfx.as_bytes();
        if !pfx_bytes
            .iter()
            .all(|&b| (33..=126).contains(&b) && b != b':')
        {
            return Verdict::Fail;
        }
        (pfx_bytes, input)
    };

    if payload.len() < 8 {
        return Verdict::Fail;
    }

    let mut chk = 1u64;
    for &b in prefix {
        cashaddr_polymod_step(&mut chk, u64::from(b.to_ascii_lowercase() & 0x1f));
    }
    cashaddr_polymod_step(&mut chk, 0);
    for &b in payload {
        let lower = b.to_ascii_lowercase();
        let val = BECH32_LUT[usize::from(lower)];
        if val == u8::MAX {
            return Verdict::Fail;
        }
        cashaddr_polymod_step(&mut chk, u64::from(val));
    }

    if chk == 1 {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// Validates a BIP-39 mnemonic phrase against a sorted 2048-word [`BinTable`].
#[must_use]
pub fn validate_bip39(input: &[u8], wordlist: &BinTable) -> Verdict {
    if wordlist.len() != 2048 || input.is_empty() {
        return Verdict::Fail;
    }

    let mut packed = [0u8; 33];
    let mut word_buf = [0u8; 32];
    let mut word_count = 0usize;
    let mut bit_pos = 0usize;

    let Ok(text) = core::str::from_utf8(input) else {
        return Verdict::Fail;
    };

    for word_str in text.split_whitespace() {
        let word = word_str.as_bytes();
        if word_count >= 24 || word.len() > word_buf.len() || !word.is_ascii() {
            return Verdict::Fail;
        }
        for (dst, &src) in word_buf[..word.len()].iter_mut().zip(word.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        let Some(word_idx) = wordlist.index_of(&word_buf[..word.len()]) else {
            return Verdict::Fail;
        };
        if word_idx >= 2048 {
            return Verdict::Fail;
        }

        for shift in (0..11).rev() {
            if ((word_idx >> shift) & 1) != 0 {
                packed[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
        word_count += 1;
    }

    let ent_bytes = match word_count {
        12 => 16usize,
        15 => 20,
        18 => 24,
        21 => 28,
        24 => 32,
        _ => return Verdict::Fail,
    };
    let cs_bits = ent_bytes / 4;

    let hash = Sha256::digest(&packed[..ent_bytes]);
    let expected_cs = hash[0] >> (8 - cs_bits);
    let actual_cs = packed[ent_bytes] >> (8 - cs_bits);

    if actual_cs == expected_cs {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

#[inline]
const fn base64_any_val(b: u8) -> Option<(u32, bool, bool)> {
    match b {
        b'A'..=b'Z' => Some(((b - b'A') as u32, false, false)),
        b'a'..=b'z' => Some(((b - b'a' + 26) as u32, false, false)),
        b'0'..=b'9' => Some(((b - b'0' + 52) as u32, false, false)),
        b'+' => Some((62, true, false)),
        b'/' => Some((63, true, false)),
        b'-' => Some((62, false, true)),
        b'_' => Some((63, false, true)),
        _ => None,
    }
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Validates a CRC-16 framed token (currently TON 48-char Base64/Base64URL user-friendly addresses).
#[must_use]
pub fn validate_crc16(input: &[u8], variant: Crc16Variant) -> Verdict {
    match variant {
        Crc16Variant::XmodemBase64Ton => {
            if input.len() != 48 {
                return Verdict::Fail;
            }
            let mut decoded = [0u8; 36];
            let mut has_std = false;
            let mut has_url = false;
            let mut out_idx = 0usize;

            for chunk in input.chunks_exact(4) {
                let Some((s0, std0, url0)) = base64_any_val(chunk[0]) else {
                    return Verdict::Fail;
                };
                let Some((s1, std1, url1)) = base64_any_val(chunk[1]) else {
                    return Verdict::Fail;
                };
                let Some((s2, std2, url2)) = base64_any_val(chunk[2]) else {
                    return Verdict::Fail;
                };
                let Some((s3, std3, url3)) = base64_any_val(chunk[3]) else {
                    return Verdict::Fail;
                };
                has_std |= std0 || std1 || std2 || std3;
                has_url |= url0 || url1 || url2 || url3;
                if has_std && has_url {
                    return Verdict::Fail;
                }

                let triple = (s0 << 18) | (s1 << 12) | (s2 << 6) | s3;
                decoded[out_idx] = ((triple >> 16) & 0xff) as u8;
                decoded[out_idx + 1] = ((triple >> 8) & 0xff) as u8;
                decoded[out_idx + 2] = (triple & 0xff) as u8;
                out_idx += 3;
            }

            if !matches!(decoded[0], 0x11 | 0x51 | 0x91 | 0xd1) {
                return Verdict::Fail;
            }
            let expected = u16::from_be_bytes([decoded[34], decoded[35]]);
            if crc16_xmodem(&decoded[..34]) == expected {
                Verdict::Pass
            } else {
                Verdict::Fail
            }
        }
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
