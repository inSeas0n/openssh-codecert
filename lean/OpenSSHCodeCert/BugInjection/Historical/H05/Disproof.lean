/-
  OpenSSHCodeCert.BugInjection.Historical.H05.Disproof — Reverted H05 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H05.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H05

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ PreauthPingDropSafe buggyPreauthPingReply := by
  intro hSafe
  have hDrop := (hSafe false false).1 (Or.inl rfl)
  rw [buggy_replies_preauth_ping] at hDrop
  exact Bool.noConfusion hDrop

end OpenSSHCodeCert.BugInjection.Historical.H05
