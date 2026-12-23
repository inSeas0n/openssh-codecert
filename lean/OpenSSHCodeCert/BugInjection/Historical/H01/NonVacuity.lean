/-
  OpenSSHCodeCert.BugInjection.Historical.H01.NonVacuity — Clean Model Non-Vacuity (CVE-2026-123158)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSHCodeCert.Proofs.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H01

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot1Auth

theorem clean_accepts_both_empty : passwdHashFloorCheck 0 true false false = true := rfl

theorem clean_accepts_floor_4 : passwdHashFloorCheck 4 false true true = true := rfl

theorem clean_rejects_short_hash_1 : passwdHashFloorCheck 1 false true true = false := rfl

theorem clean_rejects_hash_mismatch : passwdHashFloorCheck 13 false true false = false := rfl

theorem spec_satisfiable : ∃ fn, PasswdHashFloorSafe fn :=
  ⟨passwdHashFloorCheck, passwdHashFloor_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H01
