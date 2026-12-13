//! Memory-bounded distinct `Hmac256` value counter (exact `HashSet` up to threshold, then `HyperLogLog`).

use std::collections::HashSet;

use ads_types::Hmac256;

/// Maximum number of distinct keys tracked exactly before switching to `HyperLogLog`.
pub const EXACT_THRESHOLD: usize = 8_192;

/// `HyperLogLog` precision (`p = 10` -> `1024` 1-byte registers = `1 KiB` heap memory).
pub const HLL_PRECISION: usize = 10;

/// Number of `HyperLogLog` registers (`2^10 = 1024`).
pub const HLL_REGISTERS: usize = 1 << HLL_PRECISION;

/// Bias-correction constant `alpha_1024 = 0.7213 / (1 + 1.079 / 1024)`.
const HLL_ALPHA_1024: f64 = 0.7213 / (1.0 + 1.079 / 1024.0);

#[derive(Debug, Clone)]
enum DistinctState {
    Exact(HashSet<Hmac256>),
    Hll(Box<[u8; HLL_REGISTERS]>),
}

/// Memory-bounded distinct `Hmac256` counter (`O(1)` 1 KiB ceiling above [`EXACT_THRESHOLD`]).
#[derive(Debug, Clone)]
pub struct BoundedDistinctCounter {
    state: DistinctState,
}

impl Default for BoundedDistinctCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundedDistinctCounter {
    /// Creates an empty counter in exact mode.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: DistinctState::Exact(HashSet::new()),
        }
    }

    /// Inserts a uniformly distributed 256-bit value HMAC.
    pub fn insert(&mut self, hmac: Hmac256) {
        match &mut self.state {
            DistinctState::Exact(set) => {
                if set.len() < EXACT_THRESHOLD {
                    set.insert(hmac);
                    return;
                }
                if set.contains(&hmac) {
                    return;
                }
                let mut regs = Box::new([0u8; HLL_REGISTERS]);
                for existing in set.iter() {
                    hll_insert(&mut regs, existing);
                }
                hll_insert(&mut regs, &hmac);
                self.state = DistinctState::Hll(regs);
            }
            DistinctState::Hll(regs) => {
                hll_insert(regs, &hmac);
            }
        }
    }

    /// Returns the exact count (up to [`EXACT_THRESHOLD`]) or the `HyperLogLog` cardinality estimate.
    #[must_use]
    pub fn count(&self) -> u64 {
        match &self.state {
            DistinctState::Exact(set) => u64::try_from(set.len()).unwrap_or(u64::MAX),
            DistinctState::Hll(regs) => {
                let min_bound = u64::try_from(EXACT_THRESHOLD).unwrap_or(u64::MAX);
                hll_estimate(regs).max(min_bound)
            }
        }
    }

    /// Returns `true` if no values have been inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match &self.state {
            DistinctState::Exact(set) => set.is_empty(),
            DistinctState::Hll(_) => false,
        }
    }

    /// Returns `true` while the counter is still in exact `HashSet` mode.
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self.state, DistinctState::Exact(_))
    }

    /// Returns the number of bytes occupied by the active backing structure (excluding stack header).
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        match &self.state {
            DistinctState::Exact(set) => set.capacity() * std::mem::size_of::<Hmac256>(),
            DistinctState::Hll(_) => HLL_REGISTERS,
        }
    }

    /// Resets the counter to empty exact mode, releasing any allocated buffers.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

fn hll_insert(regs: &mut [u8; HLL_REGISTERS], hmac: &Hmac256) {
    // Hmac256 is already uniformly distributed SHA-256 HMAC output; take the first 64 bits directly.
    let mut word_bytes = [0u8; 8];
    word_bytes.copy_from_slice(&hmac.0[..8]);
    let word = u64::from_le_bytes(word_bytes);

    let idx = usize::try_from(word >> (64 - HLL_PRECISION)).unwrap_or(0) & (HLL_REGISTERS - 1);
    let remaining = word << HLL_PRECISION;
    let remaining_bits = u32::try_from(64 - HLL_PRECISION).unwrap_or(54);
    let rho = u8::try_from(remaining.leading_zeros().min(remaining_bits) + 1).unwrap_or(55);

    if rho > regs[idx] {
        regs[idx] = rho;
    }
}

fn hll_estimate(regs: &[u8; HLL_REGISTERS]) -> u64 {
    const M_F64: f64 = 1024.0;
    let mut sum = 0.0_f64;
    let mut zeros = 0u32;

    for &reg in regs {
        if reg == 0 {
            zeros = zeros.saturating_add(1);
        }
        sum += 2.0_f64.powi(-i32::from(reg));
    }

    let raw = HLL_ALPHA_1024 * M_F64 * M_F64 / sum;
    let est = if raw <= 2.5 * M_F64 && zeros > 0 {
        M_F64 * (M_F64 / f64::from(zeros)).ln()
    } else {
        raw
    };

    round_non_negative_f64_to_u64(est)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn round_non_negative_f64_to_u64(v: f64) -> u64 {
    const MAX_SAFE_U64_F64: f64 = 18_446_744_073_709_549_568.0;
    if !v.is_finite() || v <= 0.0 {
        return 0;
    }
    if v >= MAX_SAFE_U64_F64 {
        return u64::MAX;
    }
    v.round() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_hmac(i: u64) -> Hmac256 {
        // SplitMix64 mixer to produce uniformly distributed 256-bit test keys deterministically.
        let mut out = [0u8; 32];
        let mut x = i.wrapping_add(0x9E37_79B9_7F4A_7C15);
        for chunk in out.chunks_exact_mut(8) {
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            chunk.copy_from_slice(&x.to_le_bytes());
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        }
        Hmac256(out)
    }

    #[test]
    fn exact_counting_up_to_threshold_including_duplicates() {
        let mut counter = BoundedDistinctCounter::new();
        assert!(counter.is_empty());
        assert_eq!(counter.count(), 0);

        for i in 0..u64::try_from(EXACT_THRESHOLD).unwrap() {
            counter.insert(synth_hmac(i));
            // Re-insert an already seen key to ensure duplicates do not trigger HLL transition.
            if i > 0 {
                counter.insert(synth_hmac(i / 2));
            }
        }

        assert!(counter.is_exact());
        assert!(!counter.is_empty());
        assert_eq!(counter.count(), u64::try_from(EXACT_THRESHOLD).unwrap());
    }

    #[test]
    fn switches_to_constant_memory_hll_above_threshold_with_reasonable_estimate() {
        let mut counter = BoundedDistinctCounter::new();
        let total = 100_000u64;
        for i in 0..total {
            counter.insert(synth_hmac(i));
        }

        assert!(
            !counter.is_exact(),
            "must switch to HyperLogLog above EXACT_THRESHOLD"
        );
        assert_eq!(
            counter.heap_bytes(),
            HLL_REGISTERS,
            "HyperLogLog backing buffer must stay strictly 1 KiB (O(1))"
        );

        let est = counter.count();
        let lower = total * 85 / 100;
        let upper = total * 115 / 100;
        assert!(
            (lower..=upper).contains(&est),
            "HLL estimate {est} outside +/-15% band [{lower}, {upper}] for true cardinality {total}"
        );

        counter.clear();
        assert!(counter.is_empty());
        assert!(counter.is_exact());
        assert_eq!(counter.count(), 0);
        assert_eq!(counter.heap_bytes(), 0);
    }
}
