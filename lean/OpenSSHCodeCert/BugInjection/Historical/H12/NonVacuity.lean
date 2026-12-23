/-
  OpenSSHCodeCert.BugInjection.Historical.H12.NonVacuity — Clean Model Non-Vacuity (CVE-2026-73281)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H12

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot3Crypto

theorem clean_accepts_locked_session_bind : lockedAgentExtCheck true 0 = true := rfl

theorem clean_accepts_unlocked_query : lockedAgentExtCheck false 1 = true := rfl

theorem nonvac_rejects_locked_query : lockedAgentExtCheck true 1 = false := rfl

theorem clean_rejects_unknown_ext : lockedAgentExtCheck false 2 = false := rfl

theorem spec_satisfiable : ∃ fn, LockedAgentExtSafe fn :=
  ⟨lockedAgentExtCheck, lockedAgentExt_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H12
