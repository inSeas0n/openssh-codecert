/-
  OpenSSHCodeCert.BugInjection.Historical.H04.Disproof — Reverted H04 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H04.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H04

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ ServerTunRestrictSafe buggyServerTun := by
  intro hSafe
  have hReject := (hSafe 3 1 false true).1 (Or.inr (Or.inl rfl))
  rw [buggy_accepts_restricted_tun] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H04
