# RFC Proposal: Double-SHA3-256 (SHA3-256d) Dedicated-ASIC Proof of Work for AI-Era Store-of-Value Security

- **Target Open RFC:** `RFC-002`
- **Author(s):** `@Seraphimchyk`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0xd75333FbA7Ce8aD546777e20108282d6D3A9aADd`

---

## 1. Summary & Core Recommendation

This RFC proposes **Double-SHA3-256 (`SHA3-256d`)** over **NIST FIPS 202 `Keccak-f[1600]`** applied to a fixed **144-byte block header** as the permanently ossified Proof-of-Work function for a post-quantum Store of Value ([`CONSTITUTION.md`](../../CONSTITUTION.md)).

1. **Dedicated-ASIC Hash PoW strictly beats HBM/GPU Memory-Hard PoW in the AI era:** AI hyperscalers own millions of HBM3e GPUs (`H100`/`H200`/`B200`) whose marginal opportunity cost during off-peak inference troughs is near zero. Under memory-hard GPU PoW, an AI hyperscaler can execute a 1-hour 51% censorship attack with **`$0` sunk CAPEX risk** (paying only `$6,300` in electricity for a 100 MW network) and return its GPUs to LLM inference immediately afterward. By contrast, pure bitwise `Keccak-f[1600]` favors single-purpose 5nm/3nm ASICs with ~`180×` better `GH/J` efficiency than H100 GPUs—forcing any 51% attacker to risk **`$157.5M+` in non-repurposable silicon CAPEX** (**`25,001×`** higher economic deterrence for a 1h attack; **`1,043×`** for a 24h attack).
2. **Why `SHA3-256d` strictly beats Bitcoin's `SHA-256d` for a new L1:** Over `800 EH/s` of existing Bitcoin `SHA-256d` ASICs could divert `< 0.1%` of global hash rate to 51%-attack a young `SHA-256d` chain at negligible cost. `Keccak-f[1600]` is completely incompatible with `SHA-256` ASICs, boasts 18+ years of NIST FIPS 202 public cryptanalysis, eliminates Merkle-Damgård length-extension, and doubling (`SHA3-256(SHA3-256(H))`) eliminates inner-sponge fixed-prefix mining shortcuts across the 144-byte (`> 136-byte` rate) header boundary.
3. **O(1) Commodity Light-Client Verification:** Measured by the accompanying clean-room Rust benchmark (`crates/pow-bench`), a single portable CPU core verifies **`213,160 headers/sec`** (`4.691 µs/header`, **`200 bytes`** of RAM, zero lookup tables)—validating **10 full years (`2,628,000` headers at `120 s` spacing) in `12.33 seconds`**.

---

## 2. Constitutional Compliance Check

- [x] Zero founder/VC premine
- [x] Hard, commodity-verifiable supply cap
- [x] Zero elliptic-curve / Shor-vulnerable assumptions
- [x] Zero trusted setup
- [x] Safe for permanent L1 ossification (no governance/upgrades required)
- [x] Permissive license compatibility (`deny.toml`)

---

## 3. Technical Specification

### 3.1 Hash Construction (`SHA3-256d`, Exact NIST FIPS 202)

- **Primitive:** Standard NIST FIPS 202 `SHA3-256` (`Keccak-f[1600]`, 24 rounds, sponge rate `r = 1088 bits = 136 bytes`, capacity `c = 512 bits = 64 bytes`, domain suffix `0x06`, final pad bit `0x80`).
- **PoW Digest:**
  `PoW(H) = SHA3-256(SHA3-256(Serialize_144(H)))`
- **Permutation Count:** Because `HEADER_BYTES = 144 > 136 = r`, the outer `SHA3-256` absorbs 2 blocks (`136 B` + remaining `8 B` with `0x06...0x80` pad), and the inner `SHA3-256` absorbs 1 block (`32 B` inner digest with pad), totaling **exactly 3 `Keccak-f[1600]` permutations** per header.
- **Validity Predicate:** Expand `n_bits` to canonical big-endian 256-bit `target` enforcing 1-to-1 bijection `encode_compact_target(expand_compact_target(n_bits)) == n_bits` (rejecting negative sign bit `0x0080_0000`, zero mantissa, exponent `> 32`, non-canonical leading zeros, and low-byte truncation). Header `H` is valid iff `PoW(H) <= target` under unsigned big-endian 256-bit comparison.

### 3.2 Fixed 144-Byte Block Header Format (`BlockHeader144`)

All integer fields are serialized in deterministic little-endian order:

| Offset | Size (B) | Field | Type | Rationale |
| ---: | ---: | :--- | :--- | :--- |
| `0..32` | 32 | `nonce` | `[u8; 32]` | Full 256-bit flat nonce serialized first (wholly inside sponge block 0 `0..136`), eliminating any first-block midstate caching shortcut and Bitcoin's 32-bit `extranonce` bottleneck |
| `32..36` | 4 | `version` | `u32` | Protocol / ossified header format version (`1`) |
| `36..68` | 32 | `prev_block_hash` | `[u8; 32]` | `SHA3-256d` PoW digest of parent header |
| `68..100` | 32 | `tx_merkle_root` | `[u8; 32]` | Merkle root over witness-stripped txids |
| `100..132` | 32 | `witness_commitment_root` | `[u8; 32]` | Separate commitment to `SLH-DSA` witnesses for light-client / compact-block separation |
| `132..140` | 8 | `timestamp` | `u64` | 64-bit Unix seconds — avoids Year-2038/2106 `u32` rollover for a 50+ yr ossified L1 |
| `140..144` | 4 | `n_bits` | `u32` | Strictly canonical compact mantissa/exponent PoW target (`encode(expand(n_bits)) == n_bits`, aligned with `RFC-001` ASERT DAA) |
| **Total** | **144** | — | — | Fits 10 years (`2,628,000` headers) in **`378.4 MB`** |

> **Why nonce-first (`0..32`) matters:** Because `SHA3-256` has rate `r = 136` bytes, placing the entire 32-byte `nonce` at bytes `0..32` guarantees that **every single bit** of the `2^256` nonce space falls strictly inside sponge block 0 (`0..136`). Unlike trailing-nonce layouts where sweeping bytes past offset `136` allows caching the first `Keccak-f[1600]` midstate (`-33.3%` permutations), nonce-first serialization enforces **all 3 `Keccak-f[1600]` permutations on every candidate nonce** with zero midstate shortcut.

### 3.3 Quantum Resistance (Grover's Algorithm & Surface-Code Timing Analysis)

1. **Asymptotic Quantum Ceiling (`>= 128-bit` security):** Grover's algorithm provides at most a quadratic speedup over unstructured preimage search. On a 256-bit `SHA3-256d` output, the theoretical quantum work floor is `O(2^128)` oracle evaluations—far beyond physical Landauer energy limits.
2. **Serial Circuit Depth Disadvantage vs. Parallel Classical ASICs:** Unlike classical hashing (which parallelizes trivially across billions of independent pipelines), Grover's speedup requires *serial* coherent iterations of the oracle. Implementing 3 serial `Keccak-f[1600]` permutations in fault-tolerant surface-code quantum logic requires `~230,000+` Toffoli/AND gates (`24 rounds × 1,600 chi ANDs × 3 permutations` plus uncomputation). Even at an optimistic `10 MHz` logical gate rate, a single Grover oracle evaluation takes milliseconds—millions of times slower per step than a `10^15 H/s` classical ASIC farm, so classical miners dominate until difficulty `d` exceeds levels far above realistic early-century targets.
3. **Graceful DAA Adaptation:** Should fault-tolerant quantum mining hardware eventually become economically competitive in decades 3–5, `RFC-001`'s Anchor ASERT DAA smoothly scales difficulty (`d -> 2d`) within the `256-bit` target space with zero consensus forks required.

### 3.4 Commodity CPU & Light-Client Verification Cost (Measured)

Measured using `cargo run --release -p pow-bench` (clean-room, zero-dependency, portable non-SIMD Rust on a single standard Linux x86_64 vCPU, `200,000` iterations):

| Metric | Measured Result (`crates/pow-bench`) |
| :--- | :--- |
| Header size | **`144 bytes`** (3 `Keccak-f[1600]` permutations) |
| Peak verification RAM | **`200 bytes`** (`[u64; 25]` sponge state, zero lookup tables) |
| Single-core latency | **`4,691.3 ns` (`4.691 µs`) / header** |
| Single-core throughput | **`213,160 headers / sec`** |
| 10-year header sync (`2,628,000` headers @ `120 s`) | **`12.33 seconds` (single core)** |

---

## 4. Adversarial Threat Model & Quantitative 51% Cost Comparison

### 4.1 The AI-Hyperscaler Attack vs. Dedicated ASIC Skin-in-the-Game

Hardware baselines modeled in `crates/pow-bench` (`AttackCostScenario::evaluate`):
- **Dedicated 5nm `Keccak-f[1600]` ASIC:** `~$1.5M / MW` deployed silicon CAPEX (`~$4,500` per `3 kW` unit), **100% sunk CAPEX at risk** (single-purpose Keccak silicon has zero secondary AI/compute utility if a 51% attack destroys the Store of Value).
- **AI Hyperscaler `H100`/`B200` Fleet (`700 W` TDP, `$0.06 / kWh`):** On an HBM/GPU-friendly PoW chain, hyperscalers already own the GPUs and incur **`$0` sunk CAPEX risk** (GPUs immediately resume LLM inference post-attack). On a dedicated `SHA3-256d` ASIC chain, general-purpose GPUs suffer an estimated **`~180×` energy-efficiency penalty (`J/GH`)** against full-custom pipelined `Keccak-f[1600]` silicon.

Output reproduced directly from `cargo run --release -p pow-bench`:

| Scenario (`$0.06/kWh`, `1.05×` honest hash rate) | GPU-PoW Hyperscaler 51% Cost (OPEX only, `$0` sunk) | `SHA3-256d` ASIC 51% Sunk CAPEX + OPEX | Security Multiplier | H100 GPUs Needed to Brute-Force ASIC Chain |
| :--- | ---: | ---: | ---: | ---: |
| Bootstrap (`10 MW`, 1h attack) | `$630` | **`$15,750,630`** | **`25,001×`** | `2,700,000` |
| Growth (`50 MW`, 1h attack) | `$3,150` | **`$78,753,150`** | **`25,001×`** | `13,500,000` |
| Mature SoV (`100 MW`, 1h attack) | `$6,300` | **`$157,506,300`** | **`25,001×`** | `27,000,000` |
| Mature SoV (`100 MW`, 24h attack) | `$151,200` | **`$157,651,200`** | **`1,043×`** | `27,000,000` |
| Global Reserve (`1,000 MW`, 24h attack) | `$1,512,000` | **`$1,576,512,000`** | **`1,043×`** | `270,000,000` |

### 4.2 Intentional Trade-Offs & Mitigations

1. **Early-Phase ASIC Manufacturing Centralization (Accepted Trade-Off):** During years 1–3, specialized `Keccak` ASIC fabrication is concentrated among leading foundries before commoditizing into open-market hardware (mirroring Bitcoin's 2013–2017 ASIC maturation curve). Attempting to "solve" early foundry concentration by staying GPU-mineable permanently exposes the chain to lethal, zero-CAPEX AI-hyperscaler attacks—an unacceptable existential risk for a 50-year Store of Value.
2. **FPGA-to-ASIC Bootstrap Window:** During Year 0–1 before dedicated `Keccak-f[1600]` ASICs tape out, existing FPGA and GPU miners provide initial distribution without exposing the chain to Bitcoin's `800+ EH/s` `SHA-256d` ASIC overhang. Because `Keccak-f[1600]` is simple enough to design in open-source RTL (`< 500` lines of Verilog), competitive multi-vendor ASIC commoditization happens rapidly once market capitalization justifies tape-out.
3. **Why Not Memory-Hard + Asymmetric ZK-Proof Verification:** Wrapping a memory-hard PoW inside a STARK/SNARK proof for light clients still leaves the underlying mining hardware aligned with AI-hyperscaler HBM GPUs, failing the core AI-era threat model while adding enormous consensus complexity.

---

## 5. Verification Artifacts (Benchmarks / Prototypes / Lean 4 Specs)

This PR ships a clean-room, zero-dependency Rust crate (`crates/pow-bench`, licensed `MIT OR Apache-2.0`, zero external crates -> `cargo-deny` Gate G0 compliant):

- **`crates/pow-bench/src/lib.rs`:**
  - Exact NIST FIPS 202 `Keccak-f[1600]`, `sha3_256`, and `sha3_256d` (zero `unsafe`).
  - `BlockHeader144` deterministic 144-byte LE codec, compact `n_bits` 256-bit target expander, and `verify_pow`.
  - `AttackCostScenario` quantitative 51% hyperscaler-GPU vs dedicated-ASIC cost model.
  - Unit tests (`cargo test --workspace --locked`) verifying:
    1. Official NIST FIPS 202 `SHA3-256` & `SHA3-256d` KAT vectors (`""`, `"abc"`, `135 B` pad-collision boundary, `136 B` rate boundary, `144 B` header boundary, and `200 B` `0xa3` multi-block KAT).
    2. Live 144-byte header micro-mining round-trip + single-bit tamper rejection across all 6 mutable header fields.
    3. Compact `n_bits` negative-sign, zero-mantissa, and 256-bit overflow rejection.
    4. Economic model security-multiplier invariants (`> 10,000×` for 1h attack at `100 MW`).
- **`crates/pow-bench/src/main.rs`:** Reproducible single-core header verification benchmark (`cargo run --release -p pow-bench`) and Markdown 51%-attack comparison table generator.
