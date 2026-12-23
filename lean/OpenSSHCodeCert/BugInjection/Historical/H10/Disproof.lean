/-
  OpenSSHCodeCert.BugInjection.Historical.H10.Disproof — Reverted H10 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H10.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H10

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ ValidRuserSafe buggyValidRuser := by
  intro hSafe
  have hReject := (hSafe witnessSpaceHyphen).2 witness_invalid_ruser
  rw [buggy_accepts_space_hyphen] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H10
