//! Clean-room, zero-dependency NIST FIPS 202 `SHA3-256` / `SHA3-256d` Proof-of-Work verifier,
//! nonce-first 144-byte block header codec, canonical compact `nBits` target math, and 51%-attack
//! economic cost model accompanying `RFC-002` (`rfcs/proposals/002-sha3-256d-asic-aligned-pow.md`).
//!
//! Zero `unsafe` code. Zero external crates (`cargo-deny` Gate G0 compliant).

/// Fixed serialized size of a `BlockHeader144` in bytes (`32 + 4 + 32 + 32 + 32 + 8 + 4`).
pub const HEADER_BYTES: usize = 144;

/// SHA3-256 sponge rate in bytes (`1088 bits / 8`).
pub const SHA3_256_RATE: usize = 136;

/// Keccak-f[1600] state footprint in bytes (`25 * 8`).
pub const KECCAK_STATE_BYTES: usize = 200;

/// Target blocks over 10 years at `T = 120 s` (`262,800 * 10`, aligned with `RFC-001`).
pub const TEN_YEAR_HEADER_COUNT: u64 = 2_628_000;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Full 24-round NIST FIPS 202 `Keccak-f[1600]` permutation over a 25-lane (200-byte) state.
#[inline]
pub fn keccak_f1600(state: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];
    let mut b = [0u64; 25];

    for &rc in &RC {
        // Theta
        for x in 0..5 {
            c[x] = state[x]
                ^ state[x + 5]
                ^ state[x + 10]
                ^ state[x + 15]
                ^ state[x + 20];
        }
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho and Pi
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[idx].rotate_left(RHO[idx]);
            }
        }

        // Chi
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

/// Exact NIST FIPS 202 `SHA3-256` digest (`r = 1088 bits`, `c = 512 bits`, domain suffix `0x06`).
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = input.chunks_exact(SHA3_256_RATE);

    for chunk in chunks.by_ref() {
        for (i, lane_bytes) in chunk.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes([
                lane_bytes[0],
                lane_bytes[1],
                lane_bytes[2],
                lane_bytes[3],
                lane_bytes[4],
                lane_bytes[5],
                lane_bytes[6],
                lane_bytes[7],
            ]);
        }
        keccak_f1600(&mut state);
    }

    let rem = chunks.remainder();
    let mut block = [0u8; SHA3_256_RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x06;
    block[SHA3_256_RATE - 1] ^= 0x80;

    for (i, lane_bytes) in block.chunks_exact(8).enumerate() {
        state[i] ^= u64::from_le_bytes([
            lane_bytes[0],
            lane_bytes[1],
            lane_bytes[2],
            lane_bytes[3],
            lane_bytes[4],
            lane_bytes[5],
            lane_bytes[6],
            lane_bytes[7],
        ]);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Double-SHA3-256 (`SHA3-256(SHA3-256(input))`) Proof-of-Work hash function.
///
/// Combined with nonce-first `BlockHeader144` serialization (`nonce` at bytes `0..32`, wholly
/// inside the first 136-byte sponge block), every distinct 256-bit nonce invalidates the first
/// sponge permutation and requires all **3** `Keccak-f[1600]` permutations with zero midstate
/// shortcut.
#[inline]
pub fn sha3_256d(input: &[u8]) -> [u8; 32] {
    let inner = sha3_256(input);
    sha3_256(&inner)
}

/// Fixed 144-byte post-quantum block header format proposed by `RFC-002`.
///
/// Serialized nonce-first (`0..32` `nonce`, `32..36` `version`, `36..68` `prev_block_hash`,
/// `68..100` `tx_merkle_root`, `100..132` `witness_commitment_root`, `132..140` `timestamp`,
/// `140..144` `n_bits`) so all 256 nonce bits reside strictly inside the first `SHA3-256`
/// sponge rate block (`0..136`), making first-block midstate caching impossible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader144 {
    pub version: u32,
    pub prev_block_hash: [u8; 32],
    pub tx_merkle_root: [u8; 32],
    /// Separate witness commitment root isolates large `SLH-DSA` witnesses for light-client sync.
    pub witness_commitment_root: [u8; 32],
    /// 64-bit Unix timestamp in seconds (eliminates Year-2038/2106 `u32` overflow for 50+ yr L1).
    pub timestamp: u64,
    /// Canonical compact 256-bit PoW target encoding (`exp << 24 | mantissa`).
    pub n_bits: u32,
    /// Full 256-bit flat nonce serialized at bytes `0..32` (wholly within sponge block 0).
    pub nonce: [u8; 32],
}

impl BlockHeader144 {
    /// Serializes the header deterministically into 144 bytes (nonce-first, little-endian integers).
    pub fn encode_144(&self) -> [u8; HEADER_BYTES] {
        let mut buf = [0u8; HEADER_BYTES];
        buf[0..32].copy_from_slice(&self.nonce);
        buf[32..36].copy_from_slice(&self.version.to_le_bytes());
        buf[36..68].copy_from_slice(&self.prev_block_hash);
        buf[68..100].copy_from_slice(&self.tx_merkle_root);
        buf[100..132].copy_from_slice(&self.witness_commitment_root);
        buf[132..140].copy_from_slice(&self.timestamp.to_le_bytes());
        buf[140..144].copy_from_slice(&self.n_bits.to_le_bytes());
        buf
    }

    /// Deserializes a nonce-first 144-byte buffer back into `BlockHeader144`.
    pub fn decode_144(buf: &[u8; HEADER_BYTES]) -> Self {
        let mut nonce = [0u8; 32];
        let mut prev_block_hash = [0u8; 32];
        let mut tx_merkle_root = [0u8; 32];
        let mut witness_commitment_root = [0u8; 32];

        nonce.copy_from_slice(&buf[0..32]);
        prev_block_hash.copy_from_slice(&buf[36..68]);
        tx_merkle_root.copy_from_slice(&buf[68..100]);
        witness_commitment_root.copy_from_slice(&buf[100..132]);

        Self {
            version: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
            prev_block_hash,
            tx_merkle_root,
            witness_commitment_root,
            timestamp: u64::from_le_bytes([
                buf[132], buf[133], buf[134], buf[135], buf[136], buf[137], buf[138], buf[139],
            ]),
            n_bits: u32::from_le_bytes([buf[140], buf[141], buf[142], buf[143]]),
            nonce,
        }
    }

    /// Computes the `SHA3-256d` PoW digest of this 144-byte header.
    #[inline]
    pub fn pow_hash(&self) -> [u8; 32] {
        sha3_256d(&self.encode_144())
    }

    /// Verifies that `n_bits` expands canonically to a valid positive 256-bit target and
    /// `pow_hash <= target` under unsigned big-endian 256-bit comparison.
    #[inline]
    pub fn verify_pow(&self) -> Result<[u8; 32], &'static str> {
        let target = expand_compact_target(self.n_bits)?;
        let hash = self.pow_hash();
        if hash_meets_target(&hash, &target) {
            Ok(hash)
        } else {
            Err("header SHA3-256d digest exceeds target")
        }
    }
}

/// Encodes a positive big-endian 256-bit target into its unique canonical compact `n_bits`
/// representation (`exp << 24 | mantissa`, with sign bit `0x0080_0000` always clear).
pub fn encode_compact_target(target_be: &[u8; 32]) -> Result<u32, &'static str> {
    let Some(first_nz) = target_be.iter().position(|&b| b != 0) else {
        return Err("zero target cannot be encoded");
    };
    let mut size = 32 - first_nz; // 1..=32
    let mut compact: u32 = if size >= 3 {
        ((target_be[first_nz] as u32) << 16)
            | ((target_be[first_nz + 1] as u32) << 8)
            | (target_be[first_nz + 2] as u32)
    } else if size == 2 {
        ((target_be[30] as u32) << 16) | ((target_be[31] as u32) << 8)
    } else {
        (target_be[31] as u32) << 16
    };

    if (compact & 0x0080_0000) != 0 {
        compact >>= 8;
        size += 1;
    }
    if size > 32 {
        return Err("target overflows canonical 256-bit positive compact encoding");
    }
    Ok(((size as u32) << 24) | compact)
}

/// Expands a compact `n_bits` field into a big-endian 256-bit target `[u8; 32]`.
///
/// Enforces strict 1-to-1 canonicality (`encode_compact_target(&target)? == n_bits`), rejecting
/// zero mantissa, negative sign bit (`0x0080_0000`), 256-bit overflow, non-canonical leading
/// zeros (e.g., `0x2000_0001` vs `0x1e01_0000`), and silently truncated low mantissa bytes.
pub fn expand_compact_target(n_bits: u32) -> Result<[u8; 32], &'static str> {
    let exp = (n_bits >> 24) as usize;
    let mantissa = n_bits & 0x00ff_ffff;
    if (mantissa & 0x0080_0000) != 0 {
        return Err("negative compact target sign bit set");
    }
    if mantissa == 0 {
        return Err("zero compact target mantissa");
    }
    if exp == 0 || exp > 32 {
        return Err("compact target exponent out of range");
    }

    let mut target = [0u8; 32];
    if exp <= 3 {
        let shifted = mantissa >> (8 * (3 - exp));
        if shifted == 0 {
            return Err("compact target underflowed to zero");
        }
        let bytes = shifted.to_be_bytes();
        target[32 - exp..32].copy_from_slice(&bytes[4 - exp..4]);
    } else {
        let start = 32 - exp;
        let b0 = ((mantissa >> 16) & 0xff) as u8;
        let b1 = ((mantissa >> 8) & 0xff) as u8;
        let b2 = (mantissa & 0xff) as u8;
        target[start] = b0;
        if start + 1 < 32 {
            target[start + 1] = b1;
        }
        if start + 2 < 32 {
            target[start + 2] = b2;
        }
    }

    if encode_compact_target(&target)? != n_bits {
        return Err("non-canonical compact target encoding");
    }
    Ok(target)
}

/// Canonical big-endian unsigned 256-bit check: `hash <= target`.
#[inline]
pub fn hash_meets_target(hash_be: &[u8; 32], target_be: &[u8; 32]) -> bool {
    for i in 0..32 {
        if hash_be[i] < target_be[i] {
            return true;
        }
        if hash_be[i] > target_be[i] {
            return false;
        }
    }
    true
}

/// Quantitative 51%-attack economic comparison between HBM/GPU-friendly PoW attacked by an
/// AI hyperscaler's idle GPU fleet vs. dedicated 5nm `SHA3-256d` Keccak-ASIC PoW.
#[derive(Debug, Clone)]
pub struct AttackCostScenario {
    pub label: &'static str,
    /// Honest network security power budget in megawatts (MW).
    pub honest_power_mw: f64,
    /// Electricity cost in USD per kWh.
    pub elec_usd_per_kwh: f64,
    /// Attack duration in hours (e.g., 1h censorship/double-spend vs 24h sustained attack).
    pub attack_hours: f64,
}

#[derive(Debug, Clone)]
pub struct AttackCostReport {
    pub label: &'static str,
    pub honest_power_mw: f64,
    pub attack_hours: f64,
    /// HBM/GPU PoW attacked by idle hyperscaler H100/B200 fleet: sunk CAPEX = $0 (repurposable).
    pub gpu_pow_hyperscaler_opex_usd: f64,
    pub gpu_pow_hyperscaler_sunk_capex_usd: f64,
    pub gpu_pow_hyperscaler_total_risk_usd: f64,
    /// Dedicated SHA3-256d ASIC PoW attacked by dedicated 5nm Keccak ASIC fleet (100% sunk).
    pub asic_pow_dedicated_opex_usd: f64,
    pub asic_pow_dedicated_sunk_capex_usd: f64,
    pub asic_pow_dedicated_total_risk_usd: f64,
    /// Dedicated SHA3-256d ASIC PoW brute-forced by an AI hyperscaler using H100 GPUs directly.
    pub asic_pow_hyperscaler_gpu_opex_usd: f64,
    pub asic_pow_hyperscaler_gpu_units_needed: u64,
    /// Ratio: (Dedicated-ASIC total attack risk) / (GPU-PoW hyperscaler total attack risk).
    pub security_multiplier: f64,
}

impl AttackCostScenario {
    /// Conservative hardware assumptions (2026 AI & 5nm silicon baselines):
    /// - Dedicated 5nm Keccak-f[1600] ASIC: ~$1,500 per kW of deployed mining silicon CAPEX
    ///   (e.g., ~$4,500 per 3 kW miner, zero non-PoW resale utility -> 100% sunk CAPEX risk).
    /// - AI Hyperscaler H100/B200 GPU (700 W TDP): ~180x worse `GH/J` energy efficiency on pure
    ///   bitwise `Keccak-f[1600]` than a full-custom 5nm pipelined Keccak ASIC, and retains 100%
    ///   inference utility afterward on an HBM-GPU PoW chain (0% sunk CAPEX risk).
    pub fn evaluate(&self) -> AttackCostReport {
        let attack_factor = 1.05;
        let asic_capex_usd_per_mw = 1_500_000.0;
        let gpu_vs_asic_energy_penalty = 180.0;
        let h100_power_mw = 0.0007;

        let gpu_attack_mw = self.honest_power_mw * attack_factor;
        let gpu_opex = gpu_attack_mw * 1_000.0 * self.attack_hours * self.elec_usd_per_kwh;
        let gpu_sunk_capex = 0.0;
        let gpu_total_risk = gpu_opex + gpu_sunk_capex;

        let asic_attack_mw = self.honest_power_mw * attack_factor;
        let asic_opex = asic_attack_mw * 1_000.0 * self.attack_hours * self.elec_usd_per_kwh;
        let asic_sunk_capex = asic_attack_mw * asic_capex_usd_per_mw;
        let asic_total_risk = asic_opex + asic_sunk_capex;

        let gpu_bruteforce_mw = asic_attack_mw * gpu_vs_asic_energy_penalty;
        let gpu_bruteforce_opex =
            gpu_bruteforce_mw * 1_000.0 * self.attack_hours * self.elec_usd_per_kwh;
        let gpu_units_needed = (gpu_bruteforce_mw / h100_power_mw).ceil() as u64;

        AttackCostReport {
            label: self.label,
            honest_power_mw: self.honest_power_mw,
            attack_hours: self.attack_hours,
            gpu_pow_hyperscaler_opex_usd: gpu_opex,
            gpu_pow_hyperscaler_sunk_capex_usd: gpu_sunk_capex,
            gpu_pow_hyperscaler_total_risk_usd: gpu_total_risk,
            asic_pow_dedicated_opex_usd: asic_opex,
            asic_pow_dedicated_sunk_capex_usd: asic_sunk_capex,
            asic_pow_dedicated_total_risk_usd: asic_total_risk,
            asic_pow_hyperscaler_gpu_opex_usd: gpu_bruteforce_opex,
            asic_pow_hyperscaler_gpu_units_needed: gpu_units_needed,
            security_multiplier: asic_total_risk / gpu_total_risk,
        }
    }
}

/// Formats a byte slice as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_256_and_256d_match_nist_fips_202_and_rate_boundaries() {
        assert_eq!(to_hex(&sha3_256(b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(to_hex(&sha3_256d(b"")), "a1292c11ccdb876535c6699e8217e1a1294190d83e4233ecc490d32df17a4116");

        assert_eq!(to_hex(&sha3_256(b"abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(to_hex(&sha3_256d(b"abc")), "f6362cbb9fb8a60f03c2f0d8124d2c6a1a828e2db8e8b05a6f699735b4492cbc");

        let msg135: Vec<u8> = (0..135).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        assert_eq!(to_hex(&sha3_256(&msg135)), "d9dcf1f98e49a79b0643a9e68fef48079ff8777c5e7e7f93469ded65f192ac71");
        assert_eq!(to_hex(&sha3_256d(&msg135)), "73581ecd52bd82f3a2ee02c9551ba80ac72960945f40c1aa9e53b7c8a64200ca");

        let msg136: Vec<u8> = (0..136).map(|i| ((i * 11 + 5) & 0xff) as u8).collect();
        assert_eq!(to_hex(&sha3_256(&msg136)), "6778ca4bc009b533026608f94fedd620877d89bec14a3ee04bca4af7077641e6");
        assert_eq!(to_hex(&sha3_256d(&msg136)), "116c3de30aa5441f884a65d94219ccf1829a4d7c2541f02441d0f073cbc8a50a");

        let msg144: Vec<u8> = (0..144).map(|i| ((i * 13 + 1) & 0xff) as u8).collect();
        assert_eq!(to_hex(&sha3_256(&msg144)), "2ada5298db40008c0d0b1803cf3eafd4daa0715cf57885b16334e81c32e2adb8");
        assert_eq!(to_hex(&sha3_256d(&msg144)), "f2c9d1317624886154e46764a1d24228597c0e225aa174f8ac59b56ffca847cc");

        let msg200 = [0xa3u8; 200];
        assert_eq!(to_hex(&sha3_256(&msg200)), "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
        assert_eq!(to_hex(&sha3_256d(&msg200)), "9f91ccde6ca72517adea2486f075522c7223d049615d639e0f98b6f8ffb5f616");
    }

    #[test]
    fn header_codec_roundtrips_and_rejects_any_single_bit_tamper() {
        let easy_bits: u32 = 0x200f_ffff;
        let mut hdr = BlockHeader144 {
            version: 1,
            prev_block_hash: [0x11; 32],
            tx_merkle_root: [0x22; 32],
            witness_commitment_root: [0x33; 32],
            timestamp: 1_796_800_000,
            n_bits: easy_bits,
            nonce: [0u8; 32],
        };

        let encoded = hdr.encode_144();
        assert_eq!(encoded.len(), HEADER_BYTES);
        assert_eq!(BlockHeader144::decode_144(&encoded), hdr);

        let mut mined_hash = None;
        for attempt in 0..10_000u64 {
            hdr.nonce[..8].copy_from_slice(&attempt.to_le_bytes());
            if let Ok(h) = hdr.verify_pow() {
                mined_hash = Some(h);
                break;
            }
        }
        let valid_hash = mined_hash.expect("should mine easy target within 10k attempts");
        assert!(valid_hash[0] <= 0x0f);

        let mut t1 = hdr.clone();
        t1.version ^= 1;
        assert_ne!(t1.pow_hash(), valid_hash);

        let mut t2 = hdr.clone();
        t2.prev_block_hash[0] ^= 1;
        assert_ne!(t2.pow_hash(), valid_hash);

        let mut t3 = hdr.clone();
        t3.tx_merkle_root[15] ^= 0x80;
        assert_ne!(t3.pow_hash(), valid_hash);

        let mut t4 = hdr.clone();
        t4.witness_commitment_root[31] ^= 1;
        assert_ne!(t4.pow_hash(), valid_hash);

        let mut t5 = hdr.clone();
        t5.timestamp ^= 1;
        assert_ne!(t5.pow_hash(), valid_hash);

        let mut t6 = hdr.clone();
        t6.nonce[0] ^= 1;
        assert_ne!(t6.pow_hash(), valid_hash);
    }

    #[test]
    fn redteam_pr43_nonce_resides_wholly_in_first_sponge_block_preventing_midstate_shortcut() {
        let base = BlockHeader144 {
            version: 1,
            prev_block_hash: [0xaa; 32],
            tx_merkle_root: [0xbb; 32],
            witness_commitment_root: [0xcc; 32],
            timestamp: 1_796_800_000,
            n_bits: 0x1f00_ffff,
            nonce: [0x00; 32],
        };
        let enc0 = base.encode_144();
        assert_eq!(&enc0[0..32], &base.nonce);

        // Mutating ANY byte of the 256-bit nonce (including bytes 24..32 that previously crossed
        // the 136-byte rate boundary) MUST modify the first 136-byte SHA3-256 sponge block,
        // forcing a fresh first Keccak-f[1600] permutation for every distinct nonce.
        for byte_idx in 0..32 {
            let mut mutated = base.clone();
            mutated.nonce[byte_idx] ^= 0x01;
            let enc_m = mutated.encode_144();
            assert_ne!(
                &enc_m[0..SHA3_256_RATE],
                &enc0[0..SHA3_256_RATE],
                "nonce byte {byte_idx} failed to affect first 136-byte sponge block"
            );
            assert_eq!(
                &enc_m[SHA3_256_RATE..HEADER_BYTES],
                &enc0[SHA3_256_RATE..HEADER_BYTES],
                "nonce mutation leaked outside bytes 0..32"
            );
        }
    }

    #[test]
    fn compact_target_enforces_strict_canonical_bijection_and_rejects_malleability() {
        // Malformed inputs
        assert!(expand_compact_target(0x0000_0000).is_err());
        assert!(expand_compact_target(0x2000_0000).is_err());
        assert!(expand_compact_target(0x2080_0001).is_err());
        assert!(expand_compact_target(0x2100_0001).is_err());
        assert!(encode_compact_target(&[0u8; 32]).is_err());
        assert!(encode_compact_target(&[0x80u8; 32]).is_err());

        // PR #43 malleability regressions: only the single canonical encoding is accepted
        assert!(expand_compact_target(0x1e01_0000).is_ok());
        assert!(expand_compact_target(0x1f00_0100).is_err());
        assert!(expand_compact_target(0x2000_0001).is_err());

        assert!(expand_compact_target(0x0201_0000).is_ok());
        assert!(expand_compact_target(0x0300_0100).is_err());
        assert!(expand_compact_target(0x0400_0001).is_err());

        // Low-byte truncation malleability rejected
        assert!(expand_compact_target(0x0200_ff00).is_ok());
        assert!(expand_compact_target(0x0200_ff01).is_err());

        // Canonical boundary vectors round-trip 1-to-1
        for &bits in &[0x0101_0000u32, 0x0200_8000, 0x0201_0000, 0x1e01_0000, 0x1f00_ffff, 0x200f_ffff, 0x207f_ffff] {
            let expanded = expand_compact_target(bits).expect("canonical bits must expand");
            assert_eq!(encode_compact_target(&expanded), Ok(bits));
        }

        let t = expand_compact_target(0x1f00_ffff).expect("valid compact target");
        assert_eq!(t[0], 0x00);
        assert_eq!(t[1], 0x00);
        assert_eq!(t[2], 0xff);
        assert_eq!(t[3], 0xff);
    }

    #[test]
    fn dedicated_asic_pow_imposes_orders_of_magnitude_higher_51_attack_risk_than_gpu_pow() {
        let sc = AttackCostScenario {
            label: "Mature SoV (100 MW, 1h attack)",
            honest_power_mw: 100.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 1.0,
        };
        let r = sc.evaluate();
        assert_eq!(r.gpu_pow_hyperscaler_sunk_capex_usd, 0.0);
        assert!(r.asic_pow_dedicated_sunk_capex_usd > 150_000_000.0);
        assert!(r.security_multiplier > 10_000.0);
        assert!(r.asic_pow_hyperscaler_gpu_units_needed > 20_000_000);
    }
}
