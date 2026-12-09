import ConsensusDaa.ConsensusDaaSpec

namespace ConsensusDaa

private theorem asertPoly_zero : asertPoly 0 = RADIX := by
  decide

private theorem asertPoly_max_lt : asertPoly (RADIX - 1) < 2 * RADIX := by
  decide

private theorem div_mono_right {a b c : Nat} (h : a ≤ b) : a / c ≤ b / c := by
  by_cases hc : c = 0
  · subst hc; simp
  · have hpos : 0 < c := Nat.pos_of_ne_zero hc
    rw [Nat.le_div_iff_mul_le hpos]
    exact Nat.le_trans (Nat.div_mul_le_self a c) h

private theorem div_antitone_left {n a b : Nat} (hab : a ≤ b) (ha : 0 < a) : n / b ≤ n / a := by
  rw [Nat.le_div_iff_mul_le ha]
  exact Nat.le_trans (Nat.mul_le_mul_left (n / b) hab) (Nat.div_mul_le_self n b)

theorem asert_poly_monotone : AsertPolyMonotoneStmt := by
  intro x y hxy
  unfold asertPoly
  have h1 : 195766423245049 * x ≤ 195766423245049 * y := Nat.mul_le_mul_left _ hxy
  have hxx : x * x ≤ y * y := Nat.mul_le_mul hxy hxy
  have h2 : 971821376 * x * x ≤ 971821376 * y * y := by
    have hmul : 971821376 * (x * x) ≤ 971821376 * (y * y) := Nat.mul_le_mul_left _ hxx
    simpa [Nat.mul_assoc] using hmul
  have hxxx : x * x * x ≤ y * y * y := Nat.mul_le_mul hxx hxy
  have h3 : 5127 * x * x * x ≤ 5127 * y * y * y := by
    have hmul : 5127 * (x * x * x) ≤ 5127 * (y * y * y) := Nat.mul_le_mul_left _ hxxx
    simpa [Nat.mul_assoc] using hmul
  have hnum :
      195766423245049 * x + 971821376 * x * x + 5127 * x * x * x + 2 ^ 47 ≤
      195766423245049 * y + 971821376 * y * y + 5127 * y * y * y + 2 ^ 47 := by
    omega
  have hdiv := div_mono_right (c := 2 ^ 48) hnum
  omega

theorem asert_poly_bounds : AsertPolyBoundsStmt := by
  intro x hx
  constructor
  · unfold asertPoly
    exact Nat.le_add_right _ _
  · have hle : x ≤ RADIX - 1 := by omega
    have hmono : asertPoly x ≤ asertPoly (RADIX - 1) := asert_poly_monotone x (RADIX - 1) hle
    exact Nat.lt_of_le_of_lt hmono asertPoly_max_lt

private theorem clampTarget_bounds (lo hi raw : Nat) (h : lo ≤ hi) :
    lo ≤ clampTarget lo hi raw ∧ clampTarget lo hi raw ≤ hi := by
  simp only [clampTarget, Nat.max_def, Nat.min_def]
  split <;> first | omega | (split <;> omega)

private theorem clampTarget_id (lo hi v : Nat) (hlo : lo ≤ v) (hhi : v ≤ hi) :
    clampTarget lo hi v = v := by
  simp only [clampTarget, Nat.max_def, Nat.min_def]
  split <;> first | omega | (split <;> omega)

theorem asert_target_clamped : AsertTargetClampedStmt := by
  intro anchorTarget heightDelta timeDelta lo hi h
  unfold asertNextTarget
  exact clampTarget_bounds lo hi _ h

private theorem radix_mul_div (a : Nat) : (a * RADIX) / RADIX = a := by
  have hpos : 0 < RADIX := by decide
  exact Nat.mul_div_cancel a hpos

theorem asert_exact_schedule_identity : AsertExactScheduleIdStmt := by
  intro anchorTarget heightDelta lo hi hlo hhi
  unfold asertNextTarget
  have hdrift :
      Int.ofNat (TARGET_SPACING * heightDelta) - Int.ofNat (TARGET_SPACING * heightDelta) = 0 := by
    omega
  rw [hdrift]
  have hq : Int.ediv 0 (Int.ofNat HALF_LIFE) = 0 := by decide
  have hr : (Int.emod 0 (Int.ofNat HALF_LIFE)).toNat = 0 := by decide
  simp only [hq, hr, Nat.zero_mul, Nat.zero_div, asertPoly_zero, radix_mul_div]
  have hshift : shiftTarget anchorTarget 0 = anchorTarget := by
    unfold shiftTarget
    simp
  rw [hshift]
  exact clampTarget_id lo hi anchorTarget hlo hhi

theorem asert_halflife_doubling : AsertHalflifeDoublingStmt := by
  intro anchorTarget heightDelta lo hi hlo hhi
  unfold asertNextTarget
  have hdrift :
      (Int.ofNat (TARGET_SPACING * heightDelta) + Int.ofNat HALF_LIFE) -
        Int.ofNat (TARGET_SPACING * heightDelta) = Int.ofNat HALF_LIFE := by
    omega
  rw [hdrift]
  have hq : Int.ediv (Int.ofNat HALF_LIFE) (Int.ofNat HALF_LIFE) = 1 := by decide
  have hr : (Int.emod (Int.ofNat HALF_LIFE) (Int.ofNat HALF_LIFE)).toNat = 0 := by decide
  simp only [hq, hr, Nat.zero_mul, Nat.zero_div, asertPoly_zero, radix_mul_div]
  have hshift : shiftTarget anchorTarget 1 = anchorTarget * 2 := by
    unfold shiftTarget
    simp
  rw [hshift]
  exact clampTarget_id lo hi (anchorTarget * 2) hlo hhi

theorem asert_halflife_halving : AsertHalflifeHalvingStmt := by
  intro anchorTarget heightDelta lo hi hlo hhi
  unfold asertNextTarget
  have hdrift :
      (Int.ofNat (TARGET_SPACING * heightDelta) - Int.ofNat HALF_LIFE) -
        Int.ofNat (TARGET_SPACING * heightDelta) = -(Int.ofNat HALF_LIFE) := by
    omega
  rw [hdrift]
  have hq : Int.ediv (-(Int.ofNat HALF_LIFE)) (Int.ofNat HALF_LIFE) = -1 := by decide
  have hr : (Int.emod (-(Int.ofNat HALF_LIFE)) (Int.ofNat HALF_LIFE)).toNat = 0 := by decide
  simp only [hq, hr, Nat.zero_mul, Nat.zero_div, asertPoly_zero, radix_mul_div]
  have hshift : shiftTarget anchorTarget (-1) = anchorTarget / 2 := by
    unfold shiftTarget
    simp
  rw [hshift]
  exact clampTarget_id lo hi (anchorTarget / 2) hlo hhi

theorem block_work_pos : BlockWorkPosStmt := by
  intro t ht
  unfold blockWork
  have hle : 1 ≤ POW2_256 / (t + 1) := by
    rw [Nat.le_div_iff_mul_le (Nat.succ_pos t)]
    omega
  omega

theorem chain_work_strict_extension : ChainWorkStrictExtStmt := by
  intro ts t ht
  unfold chainWork
  rw [List.foldl_append]
  simp only [List.foldl]
  have hpos : 0 < blockWork t := block_work_pos t ht
  omega

theorem block_work_antitone : BlockWorkAntitoneStmt := by
  intro t1 t2 hle
  unfold blockWork
  exact div_antitone_left (Nat.succ_le_succ hle) (Nat.succ_pos t1)

end ConsensusDaa
