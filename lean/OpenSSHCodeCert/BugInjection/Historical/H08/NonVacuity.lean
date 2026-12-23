/-
  OpenSSHCodeCert.BugInjection.Historical.H08.NonVacuity — Clean Model Non-Vacuity (CVE-2025-26465)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H08

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot2Transport

theorem clean_accepts_zero_rc : hostKeyVerifyRcAccept 0 = true := rfl

theorem clean_rejects_neg1_rc : hostKeyVerifyRcAccept (-1) = false := rfl

theorem clean_rejects_neg2_rc : hostKeyVerifyRcAccept (-2) = false := rfl

theorem clean_rejects_pos1_rc : hostKeyVerifyRcAccept 1 = false := rfl

theorem spec_satisfiable : ∃ fn, HostKeyVerifyRcSafe fn :=
  ⟨hostKeyVerifyRcAccept, hostKeyVerifyRc_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H08
