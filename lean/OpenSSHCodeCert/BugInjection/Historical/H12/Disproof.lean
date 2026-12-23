/-
  OpenSSHCodeCert.BugInjection.Historical.H12.Disproof — Reverted H12 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H12.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H12

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ LockedAgentExtSafe buggyLockedAgentExt := by
  intro hSafe
  have hReject := (hSafe true 1).2.1 rfl witness_query_ne_zero
  rw [buggy_accepts_locked_query] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H12
