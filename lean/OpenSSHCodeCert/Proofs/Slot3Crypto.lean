/-
  OpenSSHCodeCert.Proofs.Slot3Crypto — Constructive Tier-1 Security Proofs for H09–H12
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.ByteSec`, `ConstellationCore.CertComb`,
  `ConstellationCore.CryptoPrim`, and `ConstellationCore.MemLayout`.
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.Slot3Crypto

namespace OpenSSHCodeCert.Proofs.Slot3Crypto

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim
open ConstellationCore.MemLayout
open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto

/-! ### H09 (`CVE-2025-61985`): `UrlDecodeNoNulSafe` -/

private theorem urlDecodeCheckAux_iff : ∀ bs st, validUrlBytesAux st bs ↔ urlDecodeCheckAux st bs = true
  | [], st => by
    cases st with
    | zero => exact ⟨fun _ => rfl, fun _ => trivial⟩
    | succ k =>
      cases k with
      | zero => exact ⟨fun hf => False.elim hf, fun h => Bool.noConfusion h⟩
      | succ _ => exact ⟨fun hf => False.elim hf, fun h => Bool.noConfusion h⟩
  | b :: rest, st => by
    cases st with
    | zero =>
      dsimp only [validUrlBytesAux, urlDecodeCheckAux]
      cases Nat.decEq b 0 with
      | isTrue h0 =>
        have hNull : isNullByte b = true := decide_eq_true h0
        rw [ite_eq_left h0, hNull, ite_eq_left (rfl : true = true)]
        exact ⟨fun hf => False.elim hf, fun h => Bool.noConfusion h⟩
      | isFalse hne0 =>
        have hNotNull : isNullByte b = false := decide_eq_false hne0
        rw [ite_eq_right hne0, hNotNull, ite_eq_right (by decide : ¬ false = true)]
        cases Nat.decEq b 37 with
        | isTrue h37 =>
          have hPct : decide (b = 37) = true := decide_eq_true h37
          rw [ite_eq_left h37, hPct, ite_eq_left (rfl : true = true)]
          exact urlDecodeCheckAux_iff rest 1
        | isFalse hne37 =>
          have hNotPct : decide (b = 37) = false := decide_eq_false hne37
          rw [ite_eq_right hne37, hNotPct, ite_eq_right (by decide : ¬ false = true)]
          exact urlDecodeCheckAux_iff rest 0
    | succ k =>
      cases k with
      | zero =>
        dsimp only [validUrlBytesAux, urlDecodeCheckAux]
        cases h1v : hexVal b with
        | none => exact ⟨fun hf => False.elim hf, fun h => Bool.noConfusion h⟩
        | some v1 => exact urlDecodeCheckAux_iff rest (v1 + 2)
      | succ v1 =>
        dsimp only [validUrlBytesAux, urlDecodeCheckAux]
        cases h2v : hexVal b with
        | none => exact ⟨fun hf => False.elim hf, fun h => Bool.noConfusion h⟩
        | some v2 =>
          dsimp only
          have ih := urlDecodeCheckAux_iff rest 0
          cases Nat.decEq (v1 * 16 + v2) 0 with
          | isTrue hz =>
            have hNullCh : isNullByte (v1 * 16 + v2) = true := decide_eq_true hz
            rw [hNullCh]
            exact ⟨fun h => False.elim (h.1 hz), fun h => Bool.noConfusion h⟩
          | isFalse hnz =>
            have hNotNullCh : isNullByte (v1 * 16 + v2) = false := decide_eq_false hnz
            rw [hNotNullCh]
            constructor
            · intro h
              exact ih.mp h.2
            · intro h
              exact ⟨hnz, ih.mpr h⟩

/-- H09 (`CVE-2025-61985`): `urlDecodeCheck` satisfies `UrlDecodeNoNulSafe`. -/
theorem urlDecodeNoNul_safe : UrlDecodeNoNulSafe urlDecodeCheck := by
  intro bs
  refine ⟨(urlDecodeCheckAux_iff bs 0).mp, ?_⟩
  intro hNot
  apply bool_eq_false_of_not_true
  intro hTrue
  exact hNot ((urlDecodeCheckAux_iff bs 0).mpr hTrue)

/-! ### H10 (`CVE-2026-35386`): `ValidRuserSafe` -/

private theorem isAsciiCtrlBool_iff (b : Nat) : isAsciiCtrl b ↔ isAsciiCtrlBool b = true := by
  unfold isAsciiCtrl isAsciiCtrlBool isHeaderCtl
  cases Nat.decEq b 9 with
  | isTrue h9 =>
    subst h9
    exact ⟨fun _ => rfl, fun _ => Or.inl (by decide)⟩
  | isFalse hne9 =>
    have h9f : decide (b = 9) = false := decide_eq_false hne9
    rw [h9f]
    constructor
    · intro h
      have hhd : decide ((b < 32 ∧ b ≠ 9) ∨ b = 127) = true :=
        decide_eq_true (match h with
          | Or.inl hlt => Or.inl ⟨hlt, hne9⟩
          | Or.inr h127 => Or.inr h127)
      rw [hhd]
      rfl
    · intro h
      have hhd : decide ((b < 32 ∧ b ≠ 9) ∨ b = 127) = true := by
        cases h0 : decide ((b < 32 ∧ b ≠ 9) ∨ b = 127) with
        | true => rfl
        | false =>
          rw [h0] at h
          exact Bool.noConfusion h
      rcases of_decide_eq_true hhd with ⟨hlt, _⟩ | h127
      · exact Or.inl hlt
      · exact Or.inr h127

private theorem isAsciiSpaceBool_iff (b : Nat) : isAsciiSpace b ↔ isAsciiSpaceBool b = true := by
  unfold isAsciiSpace isAsciiSpaceBool
  exact ⟨decide_eq_true, of_decide_eq_true⟩

private theorem isShellMetaBool_iff (b : Nat) : isShellMeta b ↔ isShellMetaBool b = true := by
  unfold isShellMeta isShellMetaBool
  exact ⟨decide_eq_true, of_decide_eq_true⟩

private theorem validRuserTailCheck_iff : ∀ bs, validRuserTail bs ↔ validRuserTailCheck bs = true
  | [] => ⟨fun _ => rfl, fun _ => trivial⟩
  | b :: rest => by
    unfold validRuserTail validRuserTailCheck
    have ih := validRuserTailCheck_iff rest
    constructor
    · intro ⟨hNotCtrl, hNotMeta, hSpHyp, hRest⟩
      have hc : isAsciiCtrlBool b = false :=
        bool_eq_false_of_not_true (fun ht => hNotCtrl ((isAsciiCtrlBool_iff b).mpr ht))
      have hm : isShellMetaBool b = false :=
        bool_eq_false_of_not_true (fun ht => hNotMeta ((isShellMetaBool_iff b).mpr ht))
      have hr : validRuserTailCheck rest = true := ih.mp hRest
      rw [hc, hm, hr]
      cases rest with
      | nil => rfl
      | cons nxt _ =>
        dsimp only
        have hsh : (isAsciiSpaceBool b && decide (nxt = 45)) = false := by
          apply bool_eq_false_of_not_true
          intro hboth
          exact hSpHyp ⟨(isAsciiSpaceBool_iff b).mpr (bool_and_left hboth),
                        of_decide_eq_true (bool_and_right hboth)⟩
        rw [hsh]
        rfl
    · intro hAll
      have h1 := bool_and_left hAll
      have hRestB := bool_and_right hAll
      have h2 := bool_and_left h1
      have hSpB := bool_and_right h1
      have hCtrlB := bool_and_left h2
      have hMetaB := bool_and_right h2
      have hNotCtrl : ¬ isAsciiCtrl b := by
        intro hc
        rw [(isAsciiCtrlBool_iff b).mp hc] at hCtrlB
        exact Bool.noConfusion hCtrlB
      have hNotMeta : ¬ isShellMeta b := by
        intro hm
        rw [(isShellMetaBool_iff b).mp hm] at hMetaB
        exact Bool.noConfusion hMetaB
      refine ⟨hNotCtrl, hNotMeta, ?_, ih.mpr hRestB⟩
      cases rest with
      | nil => exact trivial
      | cons nxt _ =>
        dsimp only at hSpB ⊢
        intro ⟨hsp, h45⟩
        rw [(isAsciiSpaceBool_iff b).mp hsp, decide_eq_true h45] at hSpB
        exact Bool.noConfusion hSpB

/-- H10 (`CVE-2026-35386`): `validRuserCheck` satisfies `ValidRuserSafe`. -/
theorem validRuser_safe : ValidRuserSafe validRuserCheck := by
  intro bs
  have hIff : validRuserSpec bs ↔ validRuserCheck bs = true := by
    cases bs with
    | nil => exact ⟨fun _ => rfl, fun _ => trivial⟩
    | cons b rest =>
      dsimp only [validRuserSpec, validRuserCheck]
      have hTail := validRuserTailCheck_iff (b :: rest)
      constructor
      · intro ⟨hne, ht⟩
        rw [decide_eq_true hne, hTail.mp ht]
        rfl
      · intro h
        exact ⟨of_decide_eq_true (bool_and_left h), hTail.mpr (bool_and_right h)⟩
  refine ⟨hIff.mp, ?_⟩
  intro hNot
  apply bool_eq_false_of_not_true
  intro hTrue
  exact hNot (hIff.mpr hTrue)

/-! ### H11 (`CVE-2024-7594`): `CertPrincipalsFailClosedSafe` + MemLayout & CryptoPrim Bridges -/

/-- H11 (`CVE-2024-7594`): `certPrincipalsCheck` satisfies `CertPrincipalsFailClosedSafe`. -/
theorem certPrincipals_safe : CertPrincipalsFailClosedSafe certPrincipalsCheck := by
  intro wantHost isHostCert validAfter validBefore verifyTime nPrincipals nameMatches
  refine ⟨?_, ?_⟩
  · intro hBad
    unfold certPrincipalsCheck
    rcases hBad with hType | hEarly | hExpired | hEmpty | hNoMatch
    · have hBeq : (wantHost == isHostCert) = false := by
        cases wantHost <;> cases isHostCert
        · exact False.elim (hType rfl)
        · rfl
        · rfl
        · exact False.elim (hType rfl)
      rw [hBeq]
      rfl
    · have hGeFalse : decide (validAfter ≤ verifyTime) = false :=
        decide_eq_false (Nat.not_le_of_gt hEarly)
      rw [hGeFalse]
      cases (wantHost == isHostCert) <;> rfl
    · have hLtFalse : decide (verifyTime < validBefore) = false :=
        decide_eq_false (Nat.not_lt_of_ge hExpired)
      rw [hLtFalse]
      cases (wantHost == isHostCert) <;> cases decide (validAfter ≤ verifyTime) <;> rfl
    · subst hEmpty
      have hPosFalse : decide (0 < 0) = false := rfl
      rw [hPosFalse]
      cases (wantHost == isHostCert) <;>
        cases decide (validAfter ≤ verifyTime) <;>
        cases decide (verifyTime < validBefore) <;> rfl
    · subst hNoMatch
      cases (wantHost == isHostCert) <;>
        cases decide (validAfter ≤ verifyTime) <;>
        cases decide (verifyTime < validBefore) <;>
        cases decide (0 < nPrincipals) <;> rfl
  · intro hType hGe hLt hPos _
    subst hType
    unfold certPrincipalsCheck
    have hBeq : (wantHost == wantHost) = true := by cases wantHost <;> rfl
    rw [hBeq, decide_eq_true hGe, decide_eq_true hLt, decide_eq_true hPos]
    rfl

/-- H11 MemLayout bridge via `ConstellationCore.MemLayout.mulFitsBound_sound`:
    every certificate principal table passing `certPrincipalsAllocOk` fits inside
    `certMaxPrincipalsBytes` without pointer-table size overflow. -/
theorem certPrincipalsAlloc_sound (nPrincipals : Nat)
    (hcur : nPrincipals ≤ certMaxPrincipalsBytes)
    (h : certPrincipalsAllocOk nPrincipals = true) :
    nPrincipals * 8 ≤ certMaxPrincipalsBytes :=
  mulFitsBound_sound hcur h

/-- H11 CryptoPrim bridge via `ConstellationCore.CryptoPrim.addNoOverflowU64_sound`:
    any certificate validity span `validAfter + ttl` passing `certValiditySpanNoOverflow`
    never wraps modulo `2^64`. -/
theorem certValiditySpan_no_wrap (validAfter ttl : UInt64)
    (h : certValiditySpanNoOverflow validAfter ttl = true) :
    (validAfter + ttl).toNat = validAfter.toNat + ttl.toNat :=
  addNoOverflowU64_sound validAfter ttl h

/-! ### H12 (`CVE-2026-73281`): `LockedAgentExtSafe` -/

/-- H12 (`CVE-2026-73281`): `lockedAgentExtCheck` satisfies `LockedAgentExtSafe`. -/
theorem lockedAgentExt_safe : LockedAgentExtSafe lockedAgentExtCheck := by
  intro isLocked extKind
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro _
    rfl
  · intro _ hNe0
    cases extKind with
    | zero => exact False.elim (hNe0 rfl)
    | succ k =>
      cases k with
      | zero => rfl
      | succ _ => rfl
  · intro _ _
    rfl
  · intro hGe2
    cases extKind with
    | zero => exact False.elim (Nat.not_le_of_gt (by decide : 0 < 2) hGe2)
    | succ k =>
      cases k with
      | zero => exact False.elim (Nat.not_le_of_gt (by decide : 1 < 2) hGe2)
      | succ _ => rfl

/-- Combined Slot 3 conjunction proving all four parser/cert/agent invariants (`H09–H12`). -/
theorem slot3_all_safe :
    UrlDecodeNoNulSafe urlDecodeCheck ∧
    ValidRuserSafe validRuserCheck ∧
    CertPrincipalsFailClosedSafe certPrincipalsCheck ∧
    LockedAgentExtSafe lockedAgentExtCheck :=
  ⟨urlDecodeNoNul_safe, validRuser_safe, certPrincipals_safe, lockedAgentExt_safe⟩

/-- Slot 3 exports 42 balanced golden vectors (`H09–H12`). -/
theorem slot3GoldenVectors_length : slot3GoldenVectors.length = 42 := rfl

end OpenSSHCodeCert.Proofs.Slot3Crypto
