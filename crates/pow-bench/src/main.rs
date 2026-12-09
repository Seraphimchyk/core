use std::hint::black_box;
use std::time::Instant;

use pow_bench::{
    AttackCostScenario, BlockHeader144, HEADER_BYTES, KECCAK_STATE_BYTES, TEN_YEAR_HEADER_COUNT,
};

fn main() {
    let mut header = BlockHeader144 {
        version: 1,
        prev_block_hash: [0x5a; 32],
        tx_merkle_root: [0xa5; 32],
        witness_commitment_root: [0x3c; 32],
        timestamp: 1_796_800_000,
        n_bits: 0x207f_ffff,
        nonce: [0u8; 32],
    };

    // Warm-up cache
    for i in 0..5_000u64 {
        header.nonce[..8].copy_from_slice(&i.to_le_bytes());
        black_box(header.verify_pow().ok());
    }

    let iters: u64 = 200_000;
    let start = Instant::now();
    let mut pass_count: u64 = 0;
    for i in 0..iters {
        header.nonce[..8].copy_from_slice(&i.to_le_bytes());
        if black_box(header.verify_pow()).is_ok() {
            pass_count += 1;
        }
    }
    let elapsed = start.elapsed();
    let ns_per_hdr = (elapsed.as_nanos() as f64) / (iters as f64);
    let hdrs_per_sec = 1_000_000_000.0 / ns_per_hdr;
    let ten_yr_sync_secs = (TEN_YEAR_HEADER_COUNT as f64) / hdrs_per_sec;

    println!("=== RFC-002 SHA3-256d (NIST FIPS 202) Single-Core Header Verification Benchmark ===");
    println!("header_bytes:        {} B (3 Keccak-f[1600] permutations)", HEADER_BYTES);
    println!("sponge_ram_state:    {} B (O(1) memory, zero lookup tables)", KECCAK_STATE_BYTES);
    println!("iterations:          {} (easy-target passes: {})", iters, pass_count);
    println!("latency_ns_per_hdr:  {:.1} ns ({:.3} us)", ns_per_hdr, ns_per_hdr / 1_000.0);
    println!("throughput_hdr_sec:  {:.0} headers/sec (single core)", hdrs_per_sec);
    println!(
        "ten_yr_sync_secs:    {:.2} s for {} headers (10 yr @ 120s blocks)",
        ten_yr_sync_secs, TEN_YEAR_HEADER_COUNT
    );
    println!();

    let scenarios = [
        AttackCostScenario {
            label: "Bootstrap (10 MW, 1h attack)",
            honest_power_mw: 10.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 1.0,
        },
        AttackCostScenario {
            label: "Growth (50 MW, 1h attack)",
            honest_power_mw: 50.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 1.0,
        },
        AttackCostScenario {
            label: "Mature SoV (100 MW, 1h attack)",
            honest_power_mw: 100.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 1.0,
        },
        AttackCostScenario {
            label: "Mature SoV (100 MW, 24h attack)",
            honest_power_mw: 100.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 24.0,
        },
        AttackCostScenario {
            label: "Global Reserve (1,000 MW, 24h attack)",
            honest_power_mw: 1_000.0,
            elec_usd_per_kwh: 0.06,
            attack_hours: 24.0,
        },
    ];

    println!("=== Quantitative 51% Attack Cost Model: HBM-GPU PoW vs SHA3-256d Dedicated-ASIC PoW ===");
    println!("| Scenario | GPU-PoW Hyperscaler 51% Cost (OPEX only, $0 sunk) | SHA3-256d ASIC 51% Sunk CAPEX + OPEX | Security Multiplier | H100 GPUs Needed to Brute-Force ASIC Chain |");
    println!("| :--- | ---: | ---: | ---: | ---: |");
    for sc in &scenarios {
        let r = sc.evaluate();
        println!(
            "| {} | ${:.0} | ${:.0} | {:.0}x | {} |",
            r.label,
            r.gpu_pow_hyperscaler_total_risk_usd,
            r.asic_pow_dedicated_total_risk_usd,
            r.security_multiplier,
            r.asic_pow_hyperscaler_gpu_units_needed
        );
    }
}
