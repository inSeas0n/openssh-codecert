/-
  OpenSSHCodeCert.BugInjection.Historical.H01.Disproof — Reverted H01 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H01.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H01

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ PasswdHashFloorSafe buggyPasswdHashFloor := by
  intro hSafe
  have hReject := (hSafe witnessLockedHashLen false true true).2.1 rfl
    (Or.inr (Or.inl witness_len_lt_floor))
  rw [buggy_accepts_locked_hash] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H01
