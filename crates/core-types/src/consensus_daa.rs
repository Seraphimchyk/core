//! Integer fixed-point Anchor ASERT difficulty adjustment (`aserti3-2d` adapted to `T = 120s`,
//! `H = 172,800s`), MTP-11 timestamp validation, and heaviest-work chain-selection helpers.
//!
//! Differential test vectors in `vectors/consensus_daa_vectors.json` are generated directly from
//! `lean/consensus-daa` (`lake exe export-vectors`) and verified byte-for-byte against this module.

/// Target block spacing in seconds (120s = 720 blocks/day, 262,800 blocks/year).
pub const TARGET_SPACING_SECS: i128 = 120;

/// ASERT difficulty half-life in seconds (2 days = 172,800s = 1,440 blocks).
pub const HALF_LIFE_SECS: i128 = 172_800;

/// Fixed-point radix `2^16 = 65536`.
pub const RADIX: u128 = 65_536;

/// Maximum local future timestamp drift tolerated at block reception (2 hours = 7,200s).
pub const MAX_FUTURE_DRIFT_SECS: u64 = 7_200;

/// Minimum window length for Median Time Past (MTP-11).
pub const MTP_WINDOW: usize = 11;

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

/// Evaluates the next PoW target under path-independent integer Anchor ASERT (`aserti3-2d`).
///
/// Requires `min_target <= max_target`. Matches `ConsensusDaa.asertNextTarget` identically for all
/// `u128` targets and signed `time_delta` values.
pub fn asert_next_target(
    anchor_target: u128,
    height_delta: u64,
    time_delta: i128,
    min_target: u128,
    max_target: u128,
) -> u128 {
    assert!(min_target <= max_target, "min_target must not exceed max_target");

    let drift: i128 = time_delta - TARGET_SPACING_SECS * (height_delta as i128);
    let q: i128 = drift.div_euclid(HALF_LIFE_SECS);
    let r: u128 = drift.rem_euclid(HALF_LIFE_SECS) as u128;

    let x: u64 = ((r * RADIX) / (HALF_LIFE_SECS as u128)) as u64;
    let poly: u128 = asert_poly(x);

    // Multiply `anchor_target * poly / RADIX` without overflowing `u128` even for large targets:
    // decompose `anchor_target = hi * RADIX + lo`, so
    // `(anchor_target * poly) / RADIX = hi * poly + (lo * poly) / RADIX`.
    let q_hi = anchor_target / RADIX;
    let q_lo = anchor_target % RADIX;
    let scaled_opt = q_hi
        .checked_mul(poly)
        .and_then(|a| a.checked_add((q_lo * poly) / RADIX));

    let shifted = match scaled_opt {
        None => max_target,
        Some(scaled) => {
            if q >= 0 {
                if scaled == 0 {
                    0
                } else if q >= 128 {
                    max_target
                } else {
                    let shift = q as u32;
                    let max_unshifted = u128::MAX >> shift;
                    if scaled > max_unshifted {
                        max_target
                    } else {
                        scaled << shift
                    }
                }
            } else {
                let neg_q = (-q) as u128;
                if neg_q >= 128 {
                    0
                } else {
                    scaled >> (neg_q as u32)
                }
            }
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

        // Simulate 500 blocks with wild 4x hash-rate bursts (30s blocks) alternating with 4x
        // droughts (210s blocks) whose mean interval still equals 120s.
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
        // Because mean spacing over 500 blocks is exactly 120s (250*30 + 250*210 = 60,000 = 500*120),
        // path-independent Anchor ASERT returns to the EXACT anchor target at block 500 with zero
        // cumulative drift or instability.
        assert_eq!(elapsed, 500 * TARGET_SPACING_SECS);
        let final_target = asert_next_target(anchor_target, 500, elapsed, min_target, max_target);
        assert_eq!(final_target, anchor_target);
        assert!(min_seen < anchor_target);
        assert!(max_seen == anchor_target);
    }

    #[test]
    fn mtp11_resists_minority_timestamp_manipulation() {
        // 6 honest blocks at t = 1000..1600, 5 malicious blocks claiming far-future timestamps.
        let window = [
            1000, 1120, 1240, 1360, 1480, 1600,
            999_999, 999_999, 999_999, 999_999, 999_999,
        ];
        // Honest majority (>= 6 of 11) pins MTP-11 to 1600 despite 5 adversarial timestamps.
        assert_eq!(median_time_past(&window), Some(1600));
        assert!(validate_block_timestamp(1600, &window, 1700).is_err());
        assert!(validate_block_timestamp(1601, &window, 1700).is_ok());
        assert!(validate_block_timestamp(1700 + MAX_FUTURE_DRIFT_SECS + 1, &window, 1700).is_err());
    }
}
