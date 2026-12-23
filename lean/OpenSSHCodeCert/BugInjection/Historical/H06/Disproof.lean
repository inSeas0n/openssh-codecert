/-
  OpenSSHCodeCert.BugInjection.Historical.H06.Disproof — Reverted H06 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H06.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H06

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ StrictKexGuardSafe buggyStrictKexPacketAllow := by
  intro hSafe
  have hReject := (hSafe true true true).1 ⟨rfl, rfl, rfl⟩
  rw [buggy_accepts_initial_strict_ignore] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H06
