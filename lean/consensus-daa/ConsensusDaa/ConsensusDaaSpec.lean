namespace ConsensusDaa

/-- Target block spacing in seconds (120s = 720 blocks/day, 262,800 blocks/year). -/
def TARGET_SPACING : Nat := 120

/-- ASERT difficulty half-life in seconds (2 days = 172,800s = 1,440 blocks). -/
def HALF_LIFE : Nat := 172800

/-- Fixed-point radix 2^16 = 65536 for deterministic integer ASERT evaluation. -/
def RADIX : Nat := 65536

/-- 2^256 work numerator for cumulative Nakamoto chain-work accounting. -/
def POW2_256 : Nat := 2 ^ 256

/--
Exact integer Q16 cubic minimax approximation of `2^(x / 65536)` on `0 <= x < 65536`,
matching Bitcoin Cash `aserti3-2d` fixed-point arithmetic with zero floating point.
-/
def asertPoly (x : Nat) : Nat :=
  RADIX + ((195766423245049 * x + 971821376 * x * x + 5127 * x * x * x + (2 ^ 47)) / (2 ^ 48))

/-- Power-of-two bit-shift step for signed integer half-life exponent `q`. -/
def shiftTarget (scaled : Nat) (q : Int) : Nat :=
  if 0 ≤ q then
    scaled * (2 ^ q.toNat)
  else
    scaled / (2 ^ (-q).toNat)

/-- Clamps a raw target into `[lo, hi]` with `lo <= hi`. -/
def clampTarget (lo hi raw : Nat) : Nat :=
  Nat.max lo (Nat.min hi raw)

/--
Anchor-based integer ASERT difficulty adjustment (`aserti3-2d` adapted to `T = 120s`, `H = 172,800s`).
Path-independent: depends solely on anchor target `anchorTarget`, elapsed heights `heightDelta`,
and signed elapsed seconds `timeDelta = t_h - t_anchor`.
-/
def asertNextTarget
    (anchorTarget : Nat)
    (heightDelta : Nat)
    (timeDelta : Int)
    (minTarget maxTarget : Nat) : Nat :=
  let drift : Int := timeDelta - Int.ofNat (TARGET_SPACING * heightDelta)
  let q : Int := Int.ediv drift (Int.ofNat HALF_LIFE)
  let r : Nat := (Int.emod drift (Int.ofNat HALF_LIFE)).toNat
  let x : Nat := (r * RADIX) / HALF_LIFE
  let scaled : Nat := (anchorTarget * asertPoly x) / RADIX
  clampTarget minTarget maxTarget (shiftTarget scaled q)

/-- Expected hashes (Nakamoto chain work) contributed by a single valid block of `target`. -/
def blockWork (target : Nat) : Nat :=
  POW2_256 / (target + 1)

/-- Cumulative PoW work across a linear sequence of block targets. -/
def chainWork (targets : List Nat) : Nat :=
  targets.foldl (fun acc t => acc + blockWork t) 0

/-- Theorem 1 statement: fractional ASERT polynomial stays strictly in `[2^16, 2^17)`. -/
def AsertPolyBoundsStmt : Prop :=
  ∀ x : Nat, x < RADIX → RADIX ≤ asertPoly x ∧ asertPoly x < 2 * RADIX

/-- Theorem 2 statement: fractional ASERT polynomial is monotonically non-decreasing. -/
def AsertPolyMonotoneStmt : Prop :=
  ∀ x y : Nat, x ≤ y → asertPoly x ≤ asertPoly y

/-- Theorem 3 statement: `asertNextTarget` always remains inside `[lo, hi]`. -/
def AsertTargetClampedStmt : Prop :=
  ∀ anchorTarget heightDelta timeDelta lo hi,
    lo ≤ hi →
    lo ≤ asertNextTarget anchorTarget heightDelta timeDelta lo hi ∧
    asertNextTarget anchorTarget heightDelta timeDelta lo hi ≤ hi

/-- Theorem 4 statement: exact on-schedule blocks leave the difficulty target unchanged. -/
def AsertExactScheduleIdStmt : Prop :=
  ∀ anchorTarget heightDelta lo hi,
    lo ≤ anchorTarget →
    anchorTarget ≤ hi →
    asertNextTarget anchorTarget heightDelta (Int.ofNat (TARGET_SPACING * heightDelta)) lo hi =
      anchorTarget

/-- Theorem 5 statement: falling behind by exactly one half-life (`+172,800s`) doubles target. -/
def AsertHalflifeDoublingStmt : Prop :=
  ∀ anchorTarget heightDelta lo hi,
    lo ≤ anchorTarget * 2 →
    anchorTarget * 2 ≤ hi →
    asertNextTarget anchorTarget heightDelta
        (Int.ofNat (TARGET_SPACING * heightDelta) + Int.ofNat HALF_LIFE) lo hi =
      anchorTarget * 2

/-- Theorem 6 statement: running ahead by exactly one half-life (`-172,800s`) halves target. -/
def AsertHalflifeHalvingStmt : Prop :=
  ∀ anchorTarget heightDelta lo hi,
    lo ≤ anchorTarget / 2 →
    anchorTarget / 2 ≤ hi →
    asertNextTarget anchorTarget heightDelta
        (Int.ofNat (TARGET_SPACING * heightDelta) - Int.ofNat HALF_LIFE) lo hi =
      anchorTarget / 2

/-- Theorem 7 statement: every valid 256-bit block target contributes strictly positive work. -/
def BlockWorkPosStmt : Prop :=
  ∀ t : Nat, t < POW2_256 → 0 < blockWork t

/-- Theorem 8 statement: appending any valid block strictly increases cumulative linear chain work. -/
def ChainWorkStrictExtStmt : Prop :=
  ∀ (ts : List Nat) (t : Nat), t < POW2_256 → chainWork ts < chainWork (ts ++ [t])

/-- Theorem 9 statement: harder (smaller) targets always yield greater-or-equal PoW work. -/
def BlockWorkAntitoneStmt : Prop :=
  ∀ t1 t2 : Nat, t1 ≤ t2 → blockWork t2 ≤ blockWork t1

end ConsensusDaa
