/-
  OpenSSHCodeCert.BugInjection.Historical.H11.NonVacuity — Clean Model Non-Vacuity (CVE-2024-7594)
  Pure-Init Lean 4.37.0 (0 sorry, <= {propext}).
-/
import OpenSSHCodeCert.Proofs.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H11

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot3Crypto

theorem clean_accepts_valid_user_cert :
    certPrincipalsCheck false false 1000 2000 1500 1 true = true := rfl

theorem clean_accepts_valid_host_cert :
    certPrincipalsCheck true true 1000 2000 1500 2 true = true := rfl

theorem nonvac_rejects_empty_principals :
    certPrincipalsCheck false false 1000 2000 1500 0 true = false := rfl

theorem clean_rejects_expired_cert :
    certPrincipalsCheck false false 1000 2000 2000 1 true = false := rfl

theorem spec_satisfiable : ∃ fn, CertPrincipalsFailClosedSafe fn :=
  ⟨certPrincipalsCheck, certPrincipals_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H11
