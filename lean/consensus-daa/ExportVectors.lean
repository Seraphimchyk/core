import ConsensusDaa

open ConsensusDaa

def minTargetVec : Nat := 1000
def maxTargetVec : Nat := 1000000000000000000000000
def anchorTargetVec : Nat := 1000000000000000000

def polySamples : List (String × Nat) := [
  ("zero", 0),
  ("quarter", 16384),
  ("half", 32768),
  ("three_quarters", 49152),
  ("max_frac", 65535)
]

def asertCases : List (String × Nat × Nat × Int × Nat × Nat) := [
  ("exact_schedule_1", anchorTargetVec, 1, 120, minTargetVec, maxTargetVec),
  ("exact_schedule_1440", anchorTargetVec, 1440, 172800, minTargetVec, maxTargetVec),
  ("plus_one_halflife", anchorTargetVec, 100, 12000 + 172800, minTargetVec, maxTargetVec),
  ("minus_one_halflife", anchorTargetVec, 2000, 240000 - 172800, minTargetVec, maxTargetVec),
  ("plus_half_halflife", anchorTargetVec, 10, 1200 + 86400, minTargetVec, maxTargetVec),
  ("minus_half_halflife", anchorTargetVec, 1000, 120000 - 86400, minTargetVec, maxTargetVec),
  ("negative_time_delta", anchorTargetVec, 1, -60, minTargetVec, maxTargetVec),
  ("slightly_slow_10s", anchorTargetVec, 50, 6010, minTargetVec, maxTargetVec),
  ("slightly_fast_10s", anchorTargetVec, 50, 5990, minTargetVec, maxTargetVec),
  ("burst_deep_drop", anchorTargetVec, 50000, 1000, minTargetVec, maxTargetVec),
  ("burst_clamp_floor", anchorTargetVec, 100000, 1000, minTargetVec, maxTargetVec),
  ("stall_clamp_ceiling", anchorTargetVec, 1, 5000000, minTargetVec, maxTargetVec),
  ("multi_day_drift_3d", anchorTargetVec, 1000, 120000 + 259200, minTargetVec, maxTargetVec)
]

def polyToJson (e : String × Nat) : String :=
  let (label, x) := e
  s!"    \{\"label\": \"{label}\", \"x\": {x}, \"poly\": {asertPoly x}}"

def asertToJson (e : String × Nat × Nat × Int × Nat × Nat) : String :=
  let (label, anchor, hd, td, lo, hi) := e
  let next := asertNextTarget anchor hd td lo hi
  s!"    \{\"label\": \"{label}\", \"anchor_target\": \"{anchor}\", \"height_delta\": {hd}, \"time_delta\": {td}, \"min_target\": \"{lo}\", \"max_target\": \"{hi}\", \"next_target\": \"{next}\"}"

def main : IO Unit := do
  let polyLines := String.intercalate ",\n" (polySamples.map polyToJson)
  let asertLines := String.intercalate ",\n" (asertCases.map asertToJson)
  let json := String.intercalate "\n" [
    "{",
    "  \"schema_version\": \"1.0.0\",",
    "  \"generated_by\": \"lean/consensus-daa (lake exe export-vectors)\",",
    s!"  \"target_spacing_secs\": {TARGET_SPACING},",
    s!"  \"half_life_secs\": {HALF_LIFE},",
    s!"  \"radix\": {RADIX},",
    "  \"poly_vectors\": [",
    polyLines,
    "  ],",
    "  \"asert_vectors\": [",
    asertLines,
    "  ]",
    "}"
  ]
  IO.println json
