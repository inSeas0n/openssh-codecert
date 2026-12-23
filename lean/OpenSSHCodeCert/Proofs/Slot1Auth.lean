/-
  OpenSSHCodeCert.Proofs.Slot1Auth — Constructive Tier-1 Security Proofs for H01–H04
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.ByteSec`, `ConstellationCore.CertComb`, and `ConstellationCore.Protocol`.
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.Slot1Auth

namespace OpenSSHCodeCert.Proofs.Slot1Auth

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.Protocol
open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth

/-- H01 (`CVE-2026-123158`): `passwdHashFloorCheck` satisfies `PasswdHashFloorSafe`. -/
theorem passwdHashFloor_safe : PasswdHashFloorSafe passwdHashFloorCheck := by
  intro hashLen bothEmpty cryptOk hashEq
  refine ⟨?_, ?_, ?_⟩
  · intro _
    rfl
  · intro _ hBad
    unfold passwdHashFloorCheck
    rcases hBad with hCrypt | hShort | hNeq
    · subst hCrypt
      rfl
    · have hSbFalse : sliceInBounds 0 minPasswordHashLen hashLen = false := by
        apply bool_eq_false_of_not_true
        intro hsb
        have hwin := sliceInBounds_sound 0 minPasswordHashLen hashLen hsb
        exact Nat.not_le_of_gt hShort hwin.2.1
      rw [hSbFalse]
      cases cryptOk <;> cases hashEq <;> rfl
    · subst hNeq
      cases cryptOk <;> cases sliceInBounds 0 minPasswordHashLen hashLen <;> rfl
  · intro _ _ hGe _
    unfold passwdHashFloorCheck
    have hSbTrue : sliceInBounds 0 minPasswordHashLen hashLen = true :=
      sliceInBounds_complete 0 minPasswordHashLen hashLen
        ⟨Nat.zero_le hashLen, hGe, by rw [Nat.zero_add]; exact hGe⟩
    rw [hSbTrue]
    rfl

/-- H01 ByteSec bridge: any non-empty password accepted by `passwdHashFloorCheck`
    carries a valid `noOverflowWindow 0 4 hashLen` prefix window. -/
theorem passwdHashFloor_nonempty_window (hashLen : Nat) (cryptOk hashEq : Bool)
    (h : passwdHashFloorCheck hashLen false cryptOk hashEq = true) :
    noOverflowWindow 0 minPasswordHashLen hashLen := by
  unfold passwdHashFloorCheck at h
  have hLeft := bool_and_left h
  have hSb := bool_and_right hLeft
  exact sliceInBounds_sound 0 minPasswordHashLen hashLen hSb

/-- H02 (`CVE-2026-106586`): `authOptRestrictMerge` satisfies `AuthOptRestrictMergeSafe`. -/
theorem authOptRestrictMerge_safe : AuthOptRestrictMergeSafe authOptRestrictMerge := by
  intro primRestr addRestr
  refine ⟨?_, ?_⟩
  · intro hOr
    rcases hOr with hp | ha
    · subst hp; rfl
    · subst ha; cases primRestr <;> rfl
  · intro _ _
    rfl

/-- H02 Protocol bridge: sequential `sshauthopt_merge` composition is monotone in `authOptRestrictEpoch`. -/
theorem authOptMerge_epoch_mono (initRestr : Bool) :
    EpochMono (authOptMergeSys initRestr) authOptRestrictEpoch := by
  intro s s' hstep
  rcases hstep with ⟨addRestr, heq⟩
  subst heq
  unfold authOptRestrictEpoch authOptRestrictMerge
  cases s.restricted with
  | false => exact Nat.zero_le _
  | true => exact Nat.le_refl 1

/-- H02 anti-rollback via `ConstellationCore.Protocol.epoch_mono_reachable`:
    once `restricted = true` in any auth-option layer, no sequence of merges can ever clear it. -/
theorem authOptMerge_restricted_irreversible (initRestr : Bool) {s0 s : AuthOptState}
    (hr : ReachableFrom (authOptMergeSys initRestr) s0 s) (h0 : s0.restricted = true) :
    s.restricted = true := by
  have hmono := epoch_mono_reachable (authOptMergeSys initRestr) authOptRestrictEpoch
    (authOptMerge_epoch_mono initRestr) hr
  unfold authOptRestrictEpoch at hmono
  rw [h0] at hmono
  cases hs : s.restricted with
  | true => rfl
  | false =>
    rw [hs] at hmono
    exact False.elim (Nat.not_lt_of_ge hmono Nat.zero_lt_one)

/-- H03 (`CVE-2026-106587`): `servconfNoneClearCheck` satisfies `ServconfNoneClearSafe`. -/
theorem servconfNoneClear_safe : ServconfNoneClearSafe servconfNoneClearCheck := by
  intro fieldId isNone isUnset hField
  have hLe : fieldId + 1 ≤ servconfPreauthFieldCount := hField
  have hSbTrue : sliceInBounds 0 (fieldId + 1) servconfPreauthFieldCount = true :=
    sliceInBounds_complete 0 (fieldId + 1) servconfPreauthFieldCount
      ⟨Nat.zero_le _, hLe, by rw [Nat.zero_add]; exact hLe⟩
  refine ⟨?_, ?_⟩
  · intro hClear
    unfold servconfNoneClearCheck
    rw [hSbTrue]
    rcases hClear with hu | hn
    · subst hu; rfl
    · subst hn; cases isUnset <;> rfl
  · intro _ _
    unfold servconfNoneClearCheck
    rw [hSbTrue]
    rfl

/-- H04 (`CVE-2026-73283`): `serverTunCheck` satisfies `ServerTunRestrictSafe`. -/
theorem serverTun_safe : ServerTunRestrictSafe serverTunCheck := by
  intro permitMask reqMode disableFwd authRestr
  refine ⟨?_, ?_⟩
  · intro hBad
    unfold serverTunCheck
    rcases hBad with hDis | hRestr | hNotMode
    · subst hDis
      rfl
    · subst hRestr
      cases disableFwd <;> rfl
    · have hPermFalse : tunModePermitted permitMask reqMode = false := by
        cases permitMask with
        | zero =>
          cases reqMode <;> rfl
        | succ p1 =>
          cases p1 with
          | zero =>
            cases reqMode with
            | zero => rfl
            | succ r1 =>
              cases r1 with
              | zero => exact False.elim (hNotMode (Or.inl ⟨rfl, Or.inl rfl⟩))
              | succ _ => rfl
          | succ p2 =>
            cases p2 with
            | zero =>
              cases reqMode with
              | zero => rfl
              | succ r1 =>
                cases r1 with
                | zero => rfl
                | succ r2 =>
                  cases r2 with
                  | zero => exact False.elim (hNotMode (Or.inr ⟨rfl, Or.inl rfl⟩))
                  | succ _ => rfl
            | succ p3 =>
              cases p3 with
              | zero =>
                cases reqMode with
                | zero => rfl
                | succ r1 =>
                  cases r1 with
                  | zero => exact False.elim (hNotMode (Or.inl ⟨rfl, Or.inr rfl⟩))
                  | succ r2 =>
                    cases r2 with
                    | zero => exact False.elim (hNotMode (Or.inr ⟨rfl, Or.inr rfl⟩))
                    | succ _ => rfl
              | succ _ =>
                cases reqMode <;> rfl
      rw [hPermFalse]
      cases disableFwd <;> cases authRestr <;> rfl
  · intro _ _ hMode
    unfold serverTunCheck
    rcases hMode with ⟨hr1, hp1 | hp3⟩ | ⟨hr2, hp2 | hp3⟩
    · subst hr1; subst hp1; rfl
    · subst hr1; subst hp3; rfl
    · subst hr2; subst hp2; rfl
    · subst hr2; subst hp3; rfl

/-- Combined Slot 1 conjunction proving all four authentication/config invariants (`H01–H04`). -/
theorem slot1_all_safe :
    PasswdHashFloorSafe passwdHashFloorCheck ∧
    AuthOptRestrictMergeSafe authOptRestrictMerge ∧
    ServconfNoneClearSafe servconfNoneClearCheck ∧
    ServerTunRestrictSafe serverTunCheck :=
  ⟨passwdHashFloor_safe, authOptRestrictMerge_safe, servconfNoneClear_safe, serverTun_safe⟩

/-- Slot 1 exports 36 balanced golden vectors (`H01–H04`). -/
theorem slot1GoldenVectors_length : slot1GoldenVectors.length = 36 := rfl

end OpenSSHCodeCert.Proofs.Slot1Auth
