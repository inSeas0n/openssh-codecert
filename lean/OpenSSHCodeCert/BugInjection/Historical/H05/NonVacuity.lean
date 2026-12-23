/-
  OpenSSHCodeCert.BugInjection.Historical.H05.NonVacuity — Clean Model Non-Vacuity (CVE-2025-26466)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H05

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot2Transport

theorem clean_accepts_postauth_ping : preauthPingReplyAllowed true false = true := rfl

theorem clean_rejects_preauth_ping : preauthPingReplyAllowed false false = false := rfl

theorem clean_rejects_rekeying_ping : preauthPingReplyAllowed true true = false := rfl

theorem spec_satisfiable : ∃ fn, PreauthPingDropSafe fn :=
  ⟨preauthPingReplyAllowed, preauthPingDrop_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H05
