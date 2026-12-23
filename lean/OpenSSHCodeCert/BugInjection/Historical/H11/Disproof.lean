/-
  OpenSSHCodeCert.BugInjection.Historical.H11.Disproof — Reverted H11 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H11.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H11

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ CertPrincipalsFailClosedSafe buggyCertPrincipalsCheck := by
  intro hSafe
  have hReject := (hSafe false false 1000 2000 1500 0 false).1
    (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
  rw [buggy_accepts_empty_principals] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H11
