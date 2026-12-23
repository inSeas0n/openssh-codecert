/-
  OpenSSHCodeCert.BugInjection.Historical.H02.Disproof — Reverted H02 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H02.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H02

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ AuthOptRestrictMergeSafe buggyAuthOptRestrictMerge := by
  intro hSafe
  have hKeep := (hSafe true false).1 (Or.inl rfl)
  rw [buggy_drops_primary_restricted] at hKeep
  exact Bool.noConfusion hKeep

end OpenSSHCodeCert.BugInjection.Historical.H02
