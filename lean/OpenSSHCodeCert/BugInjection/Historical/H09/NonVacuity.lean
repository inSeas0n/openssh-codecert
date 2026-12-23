/-
  OpenSSHCodeCert.BugInjection.Historical.H09.NonVacuity — Clean Model Non-Vacuity (CVE-2025-61985)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSHCodeCert.Proofs.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H09

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot3Crypto

theorem clean_accepts_empty : urlDecodeCheck [] = true := rfl

theorem clean_accepts_percent_20 :
    urlDecodeCheck [97, 108, 105, 99, 101, 37, 50, 48, 98, 111, 98] = true := rfl

theorem clean_rejects_percent_00 :
    urlDecodeCheck [97, 108, 105, 99, 101, 37, 48, 48, 98, 111, 98] = false := rfl

theorem clean_rejects_truncated_escape :
    urlDecodeCheck [98, 97, 100, 37, 50] = false := rfl

theorem spec_satisfiable : ∃ fn, UrlDecodeNoNulSafe fn :=
  ⟨urlDecodeCheck, urlDecodeNoNul_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H09
