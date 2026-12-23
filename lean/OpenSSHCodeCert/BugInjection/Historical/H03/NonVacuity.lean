/-
  OpenSSHCodeCert.BugInjection.Historical.H03.NonVacuity — Clean Model Non-Vacuity (CVE-2026-106587)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSHCodeCert.Proofs.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H03

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot1Auth

theorem clean_clears_principals_none : servconfNoneClearCheck 0 true false = true := rfl

theorem clean_clears_ca_none : servconfNoneClearCheck 1 true false = true := rfl

theorem clean_clears_banner_none : servconfNoneClearCheck 2 true false = true := rfl

theorem clean_keeps_concrete_path : servconfNoneClearCheck 0 false false = false := rfl

theorem spec_satisfiable : ∃ fn, ServconfNoneClearSafe fn :=
  ⟨servconfNoneClearCheck, servconfNoneClear_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H03
