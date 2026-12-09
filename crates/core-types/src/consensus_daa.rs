//! Integer fixed-point Anchor ASERT difficulty adjustment (`aserti3-2d` adapted to `T = 120s`,
//! `H = 172,800s`), full 256-bit target arithmetic (`U256` / `[u8; 32]`), MTP-11 timestamp
//! validation, and heaviest-work chain-selection helpers.
//!
//! Differential test vectors in `vectors/consensus_daa_vectors.json` are generated directly from
//! `lean/consensus-daa` (`lake exe export-vectors`). All intermediate ASERT products execute in
//! exact 320-bit limb arithmetic (`[u64; 5]`) and overflow-free Euclidean drift decomposition so
//! Rust matches `ConsensusDaa.asertNextTarget` over unbounded `Nat` / `Int` for every 256-bit
//! target and every `(u64, i128)` input pair without debug panics or release wrap-around.

use core::cmp::Ordering;

/// Target block spacing in seconds (`T = 120s`, 720 blocks/day, 262,800 blocks/year).
pub const TARGET_SPACING_SECS: i128 = 120;

/// ASERT difficulty half-life in seconds (`H = 172,800s = 2 days = 1,440 blocks`).
pub const HALF_LIFE_SECS: i128 = 172_800;

/// Fixed-point radix `2^16 = 65536`.
pub const RADIX: u128 = 65_536;

/// Maximum local future timestamp drift tolerated at block reception (2 hours = 7,200s).
pub const MAX_FUTURE_DRIFT_SECS: u64 = 7_200;

/// Minimum window length for Median Time Past (MTP-11).
pub const MTP_WINDOW: usize = 11;

/// Exact unsigned 256-bit integer stored as four little-endian 64-bit limbs (`[w0, w1, w2, w3]`).
///
/// Compatible with `ConsensusDaaSpec.lean` (`POW2_256 = 2^256`) and `RFC-002` big-endian
/// `[u8; 32]` PoW targets (e.g., `0x1f00_ffff`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    #[inline]
    pub const fn to_u128_saturating(self) -> u128 {
        if self.0[2] != 0 || self.0[3] != 0 {
            u128::MAX
        } else {
            (self.0[0] as u128) | ((self.0[1] as u128) << 64)
        }
    }

    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let w3 = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w2 = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let w1 = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let w0 = u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Self([w0, w1, w2, w3])
    }

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 32] {
        let b3 = self.0[3].to_be_bytes();
        let b2 = self.0[2].to_be_bytes();
        let b1 = self.0[1].to_be_bytes();
        let b0 = self.0[0].to_be_bytes();
        [
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
            b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7],
            b1[0], b1[1], b1[2], b1[3], b1[4], b1[5], b1[6], b1[7],
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7],
        ]
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }
}

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0[3]
            .cmp(&other.0[3])
            .then_with(|| self.0[2].cmp(&other.0[2]))
            .then_with(|| self.0[1].cmp(&other.0[1]))
            .then_with(|| self.0[0].cmp(&other.0[0]))
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Exact integer Q16 cubic minimax approximation of `2^(x / 65536)` for `0 <= x < 65536`.
///
/// Matches `ConsensusDaa.asertPoly` in `lean/consensus-daa/ConsensusDaa/ConsensusDaaSpec.lean`
/// with zero floating-point operations and zero overflow in `u128`.
#[inline]
pub const fn asert_poly(x: u64) -> u128 {
    let xu = x as u128;
    let x2 = xu * xu;
    let x3 = x2 * xu;
    let num = 195_766_423_245_049u128 * xu
        + 971_821_376u128 * x2
        + 5_127u128 * x3
        + (1u128 << 47);
    RADIX + (num >> 48)
}

/// Computes exact mathematical Euclidean `(q, r)` of `drift = time_delta - 120 * height_delta`
/// divided by `HALF_LIFE_SECS = 172,800`, with `0 <= r < 172,800`, without ever overflowing or
/// panicking for ANY `(height_delta: u64, time_delta: i128)` (including `time_delta == i128::MIN`
/// and `height_delta == u64::MAX`).
#[inline]
pub fn euclidean_drift_div_rem(height_delta: u64, time_delta: i128) -> (i128, u128) {
    const H_U: u128 = HALF_LIFE_SECS as u128;
    // HALF_LIFE_SECS == 172_800 > 0, so div_euclid / rem_euclid never overflow even on i128::MIN.
    let qt: i128 = time_delta.div_euclid(HALF_LIFE_SECS);
    let rt: u128 = time_delta.rem_euclid(HALF_LIFE_SECS) as u128;

    // 120 * u64::MAX < 2^71 < 2^128; qe < 2^54 fits in i128 with >70 bits of headroom.
    let expected: u128 = (TARGET_SPACING_SECS as u128) * (height_delta as u128);
    let qe: i128 = (expected / H_U) as i128;
    let re: u128 = expected % H_U;

    // |qt| < 2^110 and 0 <= qe < 2^54, so qt - qe - 1 can never overflow i128.
    if rt >= re {
        (qt - qe, rt - re)
    } else {
        (qt - qe - 1, rt + H_U - re)
    }
}

/// Evaluates the next 256-bit PoW target under path-independent integer Anchor ASERT
/// (`aserti3-2d` adapted to `T = 120s`, `H = 172,800s`).
///
/// Requires `min_target <= max_target`. Matches `ConsensusDaa.asertNextTarget` bit-for-bit across
/// the full 256-bit target domain (`0..=2^256 - 1`) and all `(u64, i128)` inputs in both debug
/// and release builds.
pub fn asert_next_target_u256(
    anchor_target: U256,
    height_delta: u64,
    time_delta: i128,
    min_target: U256,
    max_target: U256,
) -> U256 {
    assert!(min_target <= max_target, "min_target must not exceed max_target");

    let (q, r) = euclidean_drift_div_rem(height_delta, time_delta);
    let x: u64 = ((r * RADIX) / (HALF_LIFE_SECS as u128)) as u64;
    let poly: u128 = asert_poly(x);

    // Exact 320-bit product `prod = anchor_target * poly` (< 2^256 * 2^17 = 2^273 < 2^320).
    let mut prod = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let cur = (anchor_target.0[i] as u128) * poly + carry;
        prod[i] = cur as u64;
        carry = cur >> 64;
    }
    prod[4] = carry as u64;

    // Exact 257-bit scaled target `scaled = prod / RADIX = prod >> 16` (`scaled[4] <= 1`).
    let mut scaled = [0u64; 5];
    for i in 0..4 {
        scaled[i] = (prod[i] >> 16) | (prod[i + 1] << 48);
    }
    scaled[4] = prod[4] >> 16;

    // Apply signed bit-shift `q` BEFORE clamping. Values >= 2^256 saturate to `U256::MAX`,
    // which is exact because `max_target <= U256::MAX < 2^256`.
    let shifted = if q == 0 {
        if scaled[4] != 0 {
            U256::MAX
        } else {
            U256([scaled[0], scaled[1], scaled[2], scaled[3]])
        }
    } else if q > 0 {
        if scaled == [0u64; 5] {
            U256::ZERO
        } else if q >= 256 {
            U256::MAX
        } else {
            let s = q as u32;
            let word_shift = (s / 64) as usize;
            let bit_shift = s % 64;
            let mut out = [0u64; 9];
            for i in 0..5 {
                out[i + word_shift] |= scaled[i] << bit_shift;
                if bit_shift > 0 {
                    out[i + word_shift + 1] |= scaled[i] >> (64 - bit_shift);
                }
            }
            if out[4] != 0 || out[5] != 0 || out[6] != 0 || out[7] != 0 || out[8] != 0 {
                U256::MAX
            } else {
                U256([out[0], out[1], out[2], out[3]])
            }
        }
    } else {
        let neg_q: u128 = q.unsigned_abs();
        if neg_q >= 257 {
            U256::ZERO
        } else {
            let s = neg_q as u32;
            let word_shift = (s / 64) as usize;
            let bit_shift = s % 64;
            let mut out = [0u64; 5];
            for i in word_shift..5 {
                let lo = scaled[i] >> bit_shift;
                let hi = if bit_shift > 0 && i + 1 < 5 {
                    scaled[i + 1] << (64 - bit_shift)
                } else {
                    0
                };
                out[i - word_shift] = lo | hi;
            }
            // Since scaled < 2^257 and neg_q >= 1, (scaled >> neg_q) < 2^256 so out[4] == 0.
            debug_assert_eq!(out[4], 0);
            U256([out[0], out[1], out[2], out[3]])
        }
    };

    if shifted < min_target {
        min_target
    } else if shifted > max_target {
        max_target
    } else {
        shifted
    }
}

/// Big-endian `[u8; 32]` convenience wrapper directly interoperable with `RFC-002` compact
/// targets (`expand_compact_target`).
#[inline]
pub fn asert_next_target_be32(
    anchor_target_be: [u8; 32],
    height_delta: u64,
    time_delta: i128,
    min_target_be: [u8; 32],
    max_target_be: [u8; 32],
) -> [u8; 32] {
    asert_next_target_u256(
        U256::from_be_bytes(anchor_target_be),
        height_delta,
        time_delta,
        U256::from_be_bytes(min_target_be),
        U256::from_be_bytes(max_target_be),
    )
    .to_be_bytes()
}

/// Evaluates the next PoW target for `u128` bounds by delegating to the exact 320-bit/256-bit
/// `asert_next_target_u256` core.
///
/// Requires `min_target <= max_target`. Matches `ConsensusDaa.asertNextTarget` identically for
/// all `u128` targets and all `(u64, i128)` inputs in both debug and release builds.
#[inline]
pub fn asert_next_target(
    anchor_target: u128,
    height_delta: u64,
    time_delta: i128,
    min_target: u128,
    max_target: u128,
) -> u128 {
    asert_next_target_u256(
        U256::from_u128(anchor_target),
        height_delta,
        time_delta,
        U256::from_u128(min_target),
        U256::from_u128(max_target),
    )
    .to_u128_saturating()
}

/// Exact Nakamoto block work `floor(2^256 / (target + 1))` returned as little-endian 320-bit
/// `[u64; 5]`, matching `ConsensusDaa.blockWork` in `ConsensusDaaSpec.lean` for all 256-bit
/// targets (including `target == U256::ZERO -> 2^256` and `target == U256::MAX -> 1`).
pub fn block_work_u256(target: U256) -> [u64; 5] {
    if target.is_zero() {
        return [0, 0, 0, 0, 1];
    }
    if target == U256::MAX {
        return [1, 0, 0, 0, 0];
    }

    // divisor = target + 1 fits in [u64; 5] with divisor[4] == 0.
    let mut divisor = [0u64; 5];
    let mut carry = 1u64;
    for i in 0..4 {
        let (sum, ov) = target.0[i].overflowing_add(carry);
        divisor[i] = sum;
        carry = u64::from(ov);
    }
    divisor[4] = carry;

    let mut rem = [0u64; 5];
    let mut quot = [0u64; 5];

    // Binary long division of 2^256 (only bit 256 set) by `divisor`.
    for bit in (0..=256usize).rev() {
        // rem <<= 1
        let mut c = 0u64;
        for limb in &mut rem {
            let next_c = *limb >> 63;
            *limb = (*limb << 1) | c;
            c = next_c;
        }
        if bit == 256 {
            rem[0] |= 1;
        }

        // Check rem >= divisor
        let mut ge = true;
        for i in (0..5).rev() {
            if rem[i] != divisor[i] {
                ge = rem[i] > divisor[i];
                break;
            }
        }
        if ge {
            let mut borrow = 0u64;
            for i in 0..5 {
                let (d1, b1) = rem[i].overflowing_sub(divisor[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                rem[i] = d2;
                borrow = u64::from(b1 || b2);
            }
            quot[bit / 64] |= 1u64 << (bit % 64);
        }
    }
    quot
}

/// Computes the Median Time Past over a window of up to 11 ancestor timestamps (standard MTP-11
/// when `recent_timestamps.len() == 11`). Returns `None` if the slice is empty.
pub fn median_time_past(recent_timestamps: &[u64]) -> Option<u64> {
    if recent_timestamps.is_empty() {
        return None;
    }
    let len = recent_timestamps.len().min(MTP_WINDOW);
    let mut buf = [0u64; MTP_WINDOW];
    buf[..len].copy_from_slice(&recent_timestamps[recent_timestamps.len() - len..]);
    buf[..len].sort_unstable();
    Some(buf[len / 2])
}

/// Validates a candidate block timestamp against `MTP-11` lower bound and local future-drift cap.
pub fn validate_block_timestamp(
    candidate_ts: u64,
    recent_timestamps: &[u64],
    local_time_secs: u64,
) -> Result<(), &'static str> {
    if let Some(mtp) = median_time_past(recent_timestamps) {
        if candidate_ts <= mtp {
            return Err("timestamp must be strictly greater than MTP-11");
        }
    }
    if candidate_ts > local_time_secs.saturating_add(MAX_FUTURE_DRIFT_SECS) {
        return Err("timestamp exceeds MAX_FUTURE_DRIFT_SECS");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_str_field<'a>(line: &'a str, key: &str) -> &'a str {
        let needle = format!("\"{key}\": \"");
        let start = line
            .find(&needle)
            .unwrap_or_else(|| panic!("missing string key {key} in line: {line}"))
            + needle.len();
        let rest = &line[start..];
        let end = rest.find('"').expect("unterminated string value");
        &rest[..end]
    }

    fn extract_i128_field(line: &str, key: &str) -> i128 {
        let needle = format!("\"{key}\": ");
        let start = line
            .find(&needle)
            .unwrap_or_else(|| panic!("missing numeric key {key} in line: {line}"))
            + needle.len();
        let rest = &line[start..];
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '-'))
            .unwrap_or(rest.len());
        rest[..end]
            .parse::<i128>()
            .unwrap_or_else(|e| panic!("failed parsing {key} in {line}: {e}"))
    }

    #[test]
    fn rust_matches_lean4_consensus_daa_vectors() {
        let raw = include_str!("../../../vectors/consensus_daa_vectors.json");
        let mut poly_checked = 0usize;
        let mut asert_checked = 0usize;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"target_spacing_secs\":") {
                assert_eq!(extract_i128_field(trimmed, "target_spacing_secs"), TARGET_SPACING_SECS);
            } else if trimmed.starts_with("\"half_life_secs\":") {
                assert_eq!(extract_i128_field(trimmed, "half_life_secs"), HALF_LIFE_SECS);
            } else if trimmed.starts_with("\"radix\":") {
                assert_eq!(extract_i128_field(trimmed, "radix") as u128, RADIX);
            } else if trimmed.starts_with("{\"label\":") && trimmed.contains("\"poly\":") {
                let x = extract_i128_field(trimmed, "x") as u64;
                let expected_poly = extract_i128_field(trimmed, "poly") as u128;
                assert_eq!(asert_poly(x), expected_poly, "poly mismatch for {trimmed}");
                poly_checked += 1;
            } else if trimmed.starts_with("{\"label\":") && trimmed.contains("\"next_target\":") {
                let anchor: u128 = extract_str_field(trimmed, "anchor_target").parse().unwrap();
                let hd = extract_i128_field(trimmed, "height_delta") as u64;
                let td = extract_i128_field(trimmed, "time_delta");
                let min_t: u128 = extract_str_field(trimmed, "min_target").parse().unwrap();
                let max_t: u128 = extract_str_field(trimmed, "max_target").parse().unwrap();
                let expected: u128 = extract_str_field(trimmed, "next_target").parse().unwrap();

                let actual = asert_next_target(anchor, hd, td, min_t, max_t);
                assert_eq!(actual, expected, "ASERT mismatch for {trimmed}");
                assert!(actual >= min_t && actual <= max_t);
                asert_checked += 1;
            }
        }

        assert_eq!(poly_checked, 5, "expected 5 Lean-verified poly vectors");
        assert_eq!(asert_checked, 13, "expected 13 Lean-verified ASERT vectors");
    }

    #[test]
    fn asert_is_path_independent_under_500_block_coin_hopping_oscillation() {
        let anchor_target: u128 = 1_000_000_000_000_000_000;
        let min_target: u128 = 1_000;
        let max_target: u128 = 1_000_000_000_000_000_000_000_000;

        let mut elapsed: i128 = 0;
        let mut max_seen = anchor_target;
        let mut min_seen = anchor_target;
        for h in 1..=500u64 {
            let dt = if ((h - 1) / 25) % 2 == 0 { 30 } else { 210 };
            elapsed += dt;
            let t = asert_next_target(anchor_target, h, elapsed, min_target, max_target);
            if t > max_seen {
                max_seen = t;
            }
            if t < min_seen {
                min_seen = t;
            }
        }
        assert_eq!(elapsed, 500 * TARGET_SPACING_SECS);
        let final_target = asert_next_target(anchor_target, 500, elapsed, min_target, max_target);
        assert_eq!(final_target, anchor_target);
        assert!(min_seen < anchor_target);
        assert!(max_seen == anchor_target);
    }

    #[test]
    fn redteam_pr41_high_anchor_negative_drift_matches_lean4_exactly() {
        // Exact counterexamples reported in PR #41 against e7a12ea:
        // anchor = 3 * 2^126 = 255_211_775_190_703_847_597_530_955_573_826_158_592 (> u128::MAX / 2)
        let anchor: u128 = 3u128 << 126;

        // 1s fast (drift = -1s, q = -1): must tighten strictly below anchor, exact match with Lean 4
        let fast_1s = asert_next_target(anchor, 1, 119, 1, u128::MAX);
        assert_eq!(
            fast_1s,
            255_209_828_079_381_897_037_170_256_637_702_701_056u128
        );
        assert!(fast_1s < anchor);

        // 10 half-lives + 1s hashflood (height_delta = 1000, time_delta = -1_608_001, q = -11)
        let flood_11 = asert_next_target(anchor, 1000, -1_608_001, 1, u128::MAX);
        assert_eq!(
            flood_11,
            249_228_347_733_771_383_825_361_578_747_756_544u128
        );
        assert!(flood_11 < fast_1s);

        // Extreme upper boundary: anchor = u128::MAX with negative drift must still tighten
        let max_fast = asert_next_target(u128::MAX, 1, 0, 1, u128::MAX);
        assert!(max_fast < u128::MAX);

        // Extreme U256::MAX with 1s fast block must tighten strictly below U256::MAX
        let u256_fast = asert_next_target_u256(U256::MAX, 1, 119, U256::ONE, U256::MAX);
        assert!(u256_fast < U256::MAX);
        assert!(u256_fast > U256::ONE);
    }

    #[test]
    fn redteam_pr41_extreme_signed_time_delta_never_panics_or_wraps() {
        // Must clamp cleanly to min_target in BOTH debug and release builds
        assert_eq!(asert_next_target(1_000_000, 1, i128::MIN, 1, u128::MAX), 1);
        assert_eq!(asert_next_target(u128::MAX, u64::MAX, i128::MIN, 42, u128::MAX), 42);
        assert_eq!(asert_next_target(1, 0, i128::MAX, 1, u128::MAX), u128::MAX);
        assert_eq!(
            asert_next_target_u256(U256::MAX, u64::MAX, i128::MIN, U256::ONE, U256::MAX),
            U256::ONE
        );
        assert_eq!(
            asert_next_target_u256(U256::ONE, 0, i128::MAX, U256::ONE, U256::MAX),
            U256::MAX
        );
    }

    #[test]
    fn u256_and_be32_target_space_matches_rfc002_genesis_and_ordering() {
        // Limb ordering must compare most-significant limb first (not little-endian array order)
        let small_hi = U256([u64::MAX, 0, 0, 0]);
        let big_hi = U256([0, 1, 0, 0]);
        assert!(small_hi < big_hi);
        assert!(U256([u64::MAX, u64::MAX, u64::MAX, 0]) < U256([0, 0, 0, 1]));

        // RFC-002 genesis target 0x1f00_ffff -> [0x00, 0x00, 0xff, 0xff, 0x00, ...]
        let mut genesis_be = [0u8; 32];
        genesis_be[2] = 0xff;
        genesis_be[3] = 0xff;
        let min_be = U256::ONE.to_be_bytes();
        let max_be = U256::MAX.to_be_bytes();

        // Round-trip big-endian bytes
        assert_eq!(U256::from_be_bytes(genesis_be).to_be_bytes(), genesis_be);

        // On-schedule identity
        assert_eq!(
            asert_next_target_be32(genesis_be, 10, 1200, min_be, max_be),
            genesis_be
        );

        // +1 half-life (+172,800s) exact doubling: 0x0000ffff... * 2 = 0x0001fffe...
        let mut doubled_be = [0u8; 32];
        doubled_be[1] = 0x01;
        doubled_be[2] = 0xff;
        doubled_be[3] = 0xfe;
        assert_eq!(
            asert_next_target_be32(genesis_be, 1, 120 + HALF_LIFE_SECS, min_be, max_be),
            doubled_be
        );

        // -1 half-life (-172,800s) exact halving: 0x0000ffff00... / 2 = 0x00007fff80...
        let mut halved_be = [0u8; 32];
        halved_be[2] = 0x7f;
        halved_be[3] = 0xff;
        halved_be[4] = 0x80;
        assert_eq!(
            asert_next_target_be32(genesis_be, 1, 120 - HALF_LIFE_SECS, min_be, max_be),
            halved_be
        );

        // 1s fast on genesis target must strictly tighten (smaller big-endian value)
        let fast_genesis = asert_next_target_be32(genesis_be, 1, 119, min_be, max_be);
        assert!(fast_genesis < genesis_be);
    }

    #[test]
    fn block_work_u256_matches_lean4_spec_boundaries_and_antitonicity() {
        assert_eq!(block_work_u256(U256::ZERO), [0, 0, 0, 0, 1]); // 2^256
        assert_eq!(block_work_u256(U256::ONE), [0, 0, 0, 1u64 << 63, 0]); // 2^255
        assert_eq!(block_work_u256(U256::MAX), [1, 0, 0, 0, 0]); // 1
        // Harder (smaller) target yields greater-or-equal work
        let w_hard = block_work_u256(U256::from_u128(100));
        let w_easy = block_work_u256(U256::from_u128(200));
        assert!(w_hard.iter().rev().cmp(w_easy.iter().rev()) == Ordering::Greater);
    }

    #[test]
    fn mtp11_resists_minority_timestamp_manipulation() {
        let window = [
            1000, 1120, 1240, 1360, 1480, 1600,
            999_999, 999_999, 999_999, 999_999, 999_999,
        ];
        assert_eq!(median_time_past(&window), Some(1600));
        assert!(validate_block_timestamp(1600, &window, 1700).is_err());
        assert!(validate_block_timestamp(1601, &window, 1700).is_ok());
        assert!(validate_block_timestamp(1700 + MAX_FUTURE_DRIFT_SECS + 1, &window, 1700).is_err());
    }
}
