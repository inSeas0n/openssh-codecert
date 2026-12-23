/-
  OpenSSHCodeCert.BugInjection.Historical.H07.NonVacuity — Clean Model Non-Vacuity (CVE-2025-32728)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H07

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot2Transport

theorem clean_accepts_allowed_forwarding : disableForwardingCheck true true false = true := rfl

theorem clean_rejects_disable_forwarding : disableForwardingCheck true true true = false := rfl

theorem clean_rejects_key_denied : disableForwardingCheck false true false = false := rfl

theorem spec_satisfiable : ∃ fn, DisableForwardingSafe fn :=
  ⟨disableForwardingCheck, disableForwarding_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H07
