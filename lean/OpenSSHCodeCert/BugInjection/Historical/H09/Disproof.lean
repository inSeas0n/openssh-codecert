/-
  OpenSSHCodeCert.BugInjection.Historical.H09.Disproof — Reverted H09 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H09.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H09

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ UrlDecodeNoNulSafe buggyUrlDecode := by
  intro hSafe
  have hReject := (hSafe witnessPercentNul).2 witness_invalid_url
  rw [buggy_accepts_percent_nul] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H09
