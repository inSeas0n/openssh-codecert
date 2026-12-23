/-
  OpenSSHCodeCert.BugInjection.Historical.H07.Disproof — Reverted H07 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H07.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H07

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ DisableForwardingSafe buggyDisableForwarding := by
  intro hSafe
  have hReject := (hSafe true true true).1 (Or.inr (Or.inr rfl))
  rw [buggy_ignores_disable_forwarding] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H07
