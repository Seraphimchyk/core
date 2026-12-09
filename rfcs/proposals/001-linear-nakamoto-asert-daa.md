# RFC Proposal: Linear Nakamoto 120s Consensus, Integer Fixed-Point ASERT-2d DAA, and Authenticated Compact-Block Relay

- **Target Open RFC:** `RFC-001`
- **Author(s):** `@Seraphimchyk`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0xd75333FbA7Ce8aD546777e20108282d6D3A9aADd`

---

## 1. Summary & Core Recommendation

This RFC recommends a maximally simple, formally verifiable consensus and propagation architecture for a **50-year, permanently ossified post-quantum Store of Value** ([`CONSTITUTION.md`](../../CONSTITUTION.md)):

1. **Linear Nakamoto Heaviest-Work Chain (`T = 120 s`, `B_max = 2 MiB`):** Reject BlockDAG (`GHOSTDAG` / `PHANTOM`) on L1. Linear chain selection (`argmax sum floor(2^256 / (target + 1))`) eliminates heuristic `k`-cluster DAG coloring, prevents duplicate `~8 KB` post-quantum witness bloat across parallel blocks, and keeps the consensus state machine small enough for total Lean 4 verification.
2. **Path-Independent Integer Fixed-Point Anchor ASERT (`aserti3-2d`, `H = 172,800 s = 2 days`) + `MTP-11`:** Replaces epoch-step retargeting and sliding-window heuristics with an exact `Q16` cubic minimax polynomial over signed Euclidean schedule drift relative to a fixed genesis/activation anchor. Zero floating-point operations, formally proven bounded and monotonic in Lean 4, and immune to multi-block coin-hopping oscillation.
3. **Authenticated TCP/QUIC `SipHash-2-4` Compact-Block Relay:** Reuses already-gossiped mempool transactions so `2 MiB` post-quantum witness blocks transmit as `~6–12 KB` 1-RTT compact sketches (`p95 <= 1.8 s` global relay, natural stale rate `~1.49%`), wrapped in opportunistic `ML-KEM-768` + `AEAD` transport encryption for state-level DPI resistance (with zero consensus dependence on `ML-KEM`).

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

### 3.1 Consensus Parameters & Chain Selection

| Parameter | Proposed Value | Rationale |
| :--- | :--- | :--- |
| Consensus topology | Linear Nakamoto heaviest-work chain | Minimal state machine; formally verifiable chain-work monotonicity; zero DAG conflict complexity |
| Fork-choice rule | `argmax Σ floor(2^256 / (target_i + 1))` | Monotonic, transitive, deterministic; strictly prefers more physical energy expenditure |
| Target block spacing (`T`) | **`120 s`** (720 blocks/day, 262,800 blocks/yr) | 5× faster confirmation than Bitcoin while keeping natural stale rate `<= 1.5%` under PQ witness payloads |
| Max serialized block size (`B_max`) | **`2,097,152 bytes` (2 MiB)** | Fits ~250–500 stateless hash-based (`SLH-DSA`) 1-in-2-out settlement txs/block (~2.1–4.2 TPS L1 settlement) |
| Finality / reorg assumptions | 6 blocks (~12 min) retail; 30 blocks (~60 min) high-value settlement | Matches Bitcoin 6-block wall-clock security (60 min) with 5× finer confirmation granularity |
| DAA algorithm | Anchor ASERT (`aserti3-2d`, `H = 172,800 s = 1,440 blocks`) | Exponential per-block smoothing, zero floating point, path-independent |
| Timestamp lower bound | `t_h > MTP_11(h - 1)` | Strict median of previous 11 block timestamps |
| Timestamp future drift cap | `t_h <= t_local + 7,200 s` (2 h) | Local reception bound; prevents far-future timestamp poisoning without network-clock consensus splits |

> **Emission Schedule Alignment:** `crates/core-types/src/emission.rs` parameterizes supply strictly by `HALVING_INTERVAL` in block heights; at `T = 120 s`, setting the genesis consensus constant to `1,050,000` blocks yields a ~4.0-year halving cadence (or `210,000` blocks for a ~291.7-day accelerated schedule) without altering any proven supply-cap invariant in `lean/monetary-invariants`.

### 3.2 Why Linear Nakamoto Strictly Beats BlockDAG for an Ossified PQ Store of Value

| Criterion | Linear Nakamoto (`T = 120 s`, `2 MiB`) | BlockDAG (`GHOSTDAG` / `PHANTOM`, e.g., 1–10 BPS) |
| :--- | :--- | :--- |
| Consensus ordering complexity | `O(1)` parent pointer + cumulative work | `NP`-hard maximum `k`-cluster problem approximated by greedy `GHOSTDAG` blue-set heuristics |
| Post-quantum witness efficiency | Zero redundant parallel inclusion | Concurrent blocks routinely include identical `8 KB` `SLH-DSA` transactions, multiplying L1 bandwidth and archival waste |
| Formal verification surface | Single-chain arithmetic invariants cleanly checkable in Lean 4 | Complex graph-theoretic merge-set and anticone invariants prone to subtle consensus-split edge cases |
| Natural stale rate at `p95 = 1.8 s` | `1 - e^(-1.8/120) = 1.49%` | Low orphan waste, but high blue-score variance and heavy header/DAG sync overhead for light clients |
| Permanent L1 ossification safety | Battle-tested for 17+ years | Requires parameter tuning (`k`, pruning depth, merge depth) as network latency shifts |

Because a Store of Value optimizes for **unbreakable settlement finality and 50-year zero-upgrade ossification**—not sub-second L1 retail throughput—BlockDAG introduces catastrophic verification complexity for a benefit L1 does not need.

### 3.3 Integer Fixed-Point Anchor ASERT (`aserti3-2d`) Specification

Let `(h_0, t_0, T_0)` be the immutable anchor height, anchor timestamp (Unix seconds), and anchor 256-bit PoW target, with consensus target bounds `1 <= T_min <= T_max < 2^256`. For any candidate block at height `h = h_0 + Δh` (`Δh >= 1`) with parent-chain elapsed time `Δt = t_{h-1} - t_0` (signed integer seconds):

1. **Signed schedule drift:**
   `drift = Δt - 120 * Δh`
2. **Euclidean half-life decomposition (`H = 172,800 s`):**
   `q = div_euclid(drift, 172800)` (signed integer exponent)
   `r = rem_euclid(drift, 172800)` (`0 <= r < 172800`)
3. **Fixed-point fractional scaling (`RADIX = 2^16 = 65536`):**
   `x = floor((r * 65536) / 172800)` (`0 <= x < 65536`)
   `poly(x) = 65536 + floor((195766423245049*x + 971821376*x^2 + 5127*x^3 + 2^47) / 2^48)`
   *(Exact Bitcoin Cash `aserti3-2d` cubic minimax approximation of `2^(x / 65536)`, with worst-case relative error `< 0.002%`, strictly monotonic, and bounded in `[65536, 131071]`.)*
4. **Target evaluation & clamping:**
   `scaled = floor((T_0 * poly(x)) / 65536)`
   `raw = scaled * 2^q` if `q >= 0`, else `floor(scaled / 2^(-q))`
   `T_next = max(T_min, min(T_max, raw))`

**Key mathematical property — Path Independence:** `T_next` depends *solely* on `(h_0, t_0, T_0)` and `(h, t_{h-1})`, never on intermediate targets. If hash rate oscillates wildly but averages nominal throughput over any horizon, cumulative rounding error is strictly bounded to `< 1 ULP` and never drifts.

### 3.4 Network Propagation & Censorship Resistance

- **BIP-152-Style Short-ID Compact Block Relay:** Post-quantum signatures (`~7.85 KB` for `SLH-DSA-SHA2-128s`) make raw `2 MiB` blocks heavy to push unencoded, yet `>99%` of valid block transactions already sit in peers' mempools. Nodes relay `cmpctblock` messages containing the `144-byte` header, prefilled coinbase, and `SipHash-2-4` 6-byte short txids (keyed per block + random nonce). A full `2 MiB` block with `400` transactions compresses to **`~4–10 KB`** on the wire (1-RTT), achieving `p95 <= 1.8 s` global propagation over standard TCP/QUIC without UDP erasure-coding amplification or packet-flood DoS risks.
- **Opportunistic Post-Quantum Transport Obfuscation:** Peer-to-peer links negotiate ephemeral `ML-KEM-768` + `ChaCha20-Poly1305` / `AES-256-GCM` v2 framing so passive ISP and state-level DPI cannot fingerprint protocol magic bytes. Importantly, `ML-KEM-768` is **strictly transport-layer** and never enters consensus validity or UTXO custody, keeping L1 free of lattice assumptions (`CONSTITUTION.md` §3).
- **Eclipse & Partition Defenses:** Outbound peer buckets enforce `/16` IPv4 and `/48` IPv6 subnet/ASN diversity (10 full-relay outbound peers + 2 dedicated block-relay-only anchor peers that never gossip addresses or mempool inventory), plus native Tor/I2P pluggable socket support and headers-first PoW pre-validation prior to allocating block bodies.

### 3.5 10-Year State-Growth & Commodity Verification Bounds

Assuming `262,800` blocks/year (`T = 120 s`), `144-byte` headers (aligned with `RFC-002`), and `B_max = 2 MiB`:

| Horizon | Cumulative Blocks | Header Chain Size (`144 B/hdr`) | Worst-Case 100%-Full Blocks | Realistic SoV Load (~20% avg fill) | Active UTXO Set (est. `72 B/UTXO`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Year 1** | 262,800 | 37.8 MB | 525.6 GiB | ~105 GiB | ~0.29 GiB (4M UTXOs) |
| **Year 5** | 1,314,000 | 189.2 MB | 2.63 TiB | ~525 GiB | ~0.86 GiB (12M UTXOs) |
| **Year 10** | 2,628,000 | **378.4 MB** | **5.26 TiB** | **~1.05 TiB** | **~1.44 GiB** (20M UTXOs) |

- **Pruned commodity node (Year 10):** Needs `< 10 GiB` total SSD (UTXO set + 378 MB headers + recent 2,000 blocks) and `<= 4 GiB` RAM — independently verifiable on a `$100–$150` single-board ARM computer or commodity laptop.
- **Archival node (Year 10):** Fits comfortably on a single consumer `8 TB` drive even at 100% continuous worst-case block saturation.

---

## 4. Adversarial Threat Model & Trade-Offs

1. **Hash-Rate Oscillation & Coin-Hopping Attacks:** Classic 2016-block epoch retargeting suffers multi-week stall spirals if 80% of miners exit suddenly; naive short-window SMAs (`LWMA`/`DAA-144`) allow timestamp/window gaming. Anchor ASERT responds smoothly on every single block (`2×` easier per 48 hours of outage) while its path-independent formula eliminates multi-block oscillation cycles (verified in our 500-block Rust simulation).
2. **Selfish Mining & Orphan Amplification:** At `p95 = 1.8 s` and `T = 120 s`, natural stale rate is `~1.49%`. Under Eyal-Sirer selfish mining with neutral network connectivity (`gamma = 0.5`), the honest-majority profitability threshold remains `~25%` (`~33%` for `gamma = 0`), closely matching Bitcoin's security profile while avoiding sub-second DAG selfish-mining races.
3. **Timestamp Warp & Timejacking:** An adversary with `< 50%` hash power controlling at most 5 of any 11 consecutive blocks cannot push `MTP-11` arbitrarily forward or backward (verified in unit tests). Combined with `MAX_FUTURE_DRIFT_SECS = 7,200 s` and ASERT's 172,800 s half-life, a 2-hour timestamp bias shifts difficulty by at most `2^(7200/172800) - 1 = 2.93%` — strictly unprofitable relative to block-rejection risk.
4. **State-Level BGP Filtering & Eclipse Attacks:** Opportunistic encrypted v2 transport defeats DPI signatures; 2 block-relay-only outbound anchors plus `/16`/`/48` bucketing and Tor/I2P fallback protect against routing-table poisoning and eclipse isolation.
5. **Intentional Trade-Offs:** This design explicitly sacrifices L1 sub-second confirmations and high retail TPS (`~2–4 TPS` L1 ceiling) in exchange for `O(1)` formal verification tractability, 10-year commodity-hardware verifiability, and permanent ossification safety. High-frequency payments belong strictly on upper settlement layers.

---

## 5. Verification Artifacts (Benchmarks / Prototypes / Lean 4 Specs)

This PR ships complete, CI-verified formal and executable artifacts:

- **Lean 4 Formal Specification (`lean/consensus-daa/ConsensusDaa/ConsensusDaaSpec.lean`) & Machine-Checked Proofs (`lean/consensus-daa/ConsensusDaa/ConsensusDaaProofs.lean`):**
  - **9 proven theorems** (`0` `sorry`, standard axioms `[propext, Classical.choice, Quot.sound]` verified by `lake exe axioms`):
    1. `asert_poly_bounds` — fractional polynomial stays strictly within `[65536, 131072)`.
    2. `asert_poly_monotone` — fractional polynomial is monotonically non-decreasing.
    3. `asert_target_clamped` — `asertNextTarget` always respects `[minTarget, maxTarget]`.
    4. `asert_exact_schedule_identity` — exact on-schedule blocks keep target invariant.
    5. `asert_halflife_doubling` — `+172,800 s` drift doubles target.
    6. `asert_halflife_halving` — `-172,800 s` drift halves target.
    7. `block_work_pos` — every valid 256-bit block target adds strictly positive PoW work.
    8. `chain_work_strict_extension` — extending a linear chain strictly increases cumulative work.
    9. `block_work_antitone` — smaller (harder) targets yield greater-or-equal PoW work.
- **Lean 4 -> Rust Executable Test Vectors (`vectors/consensus_daa_vectors.json`):** Exported directly via `cd lean/consensus-daa && lake exe export-vectors` (5 polynomial boundary vectors + 13 ASERT schedule/drift/clamp vectors).
- **Formalization Registry (`lean/formalization.yaml`):** Registers the `consensus-daa` package and all 9 verified theorems.
- **Rust Reference Implementation & Simulations (`crates/core-types/src/consensus_daa.rs`):** Zero-dependency full 256-bit `U256` / `[u8; 32]` (with exact 320-bit intermediate limb products, overflow-free Euclidean drift decomposition, `block_work_u256`, and `u128` wrapper) ASERT + `MTP-11` implementation passing `cargo test --workspace --locked` in both debug and release builds, including 100% differential vector verification against Lean 4, full `PR #41` boundary regressions, a 500-block coin-hopping oscillation path-independence test, and an `MTP-11` adversarial timestamp bound test.
