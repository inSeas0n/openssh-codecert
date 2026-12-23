/-
  OpenSSHCodeCert.BugInjection.Historical.H10.NonVacuity — Clean Model Non-Vacuity (CVE-2026-35386)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSHCodeCert.Proofs.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H10

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot3Crypto

theorem clean_accepts_alice : validRuserCheck [97, 108, 105, 99, 101] = true := rfl

theorem clean_accepts_interior_hyphen :
    validRuserCheck [117, 115, 101, 114, 45, 110, 97, 109, 101] = true := rfl

theorem clean_rejects_leading_hyphen :
    validRuserCheck [45, 111, 80, 114, 111, 120, 121] = false := rfl

theorem nonvac_rejects_space_hyphen :
    validRuserCheck [97, 108, 105, 99, 101, 32, 45, 111] = false := rfl

theorem spec_satisfiable : ∃ fn, ValidRuserSafe fn :=
  ⟨validRuserCheck, validRuser_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H10
