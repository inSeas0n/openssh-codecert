/-
  OpenSSHCodeCert.BugInjection.Historical.H06.NonVacuity — Clean Model Non-Vacuity (CVE-2023-48795)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H06

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot2Transport

theorem clean_accepts_kexinit : strictKexPacketAllow true true false = true := rfl

theorem clean_accepts_post_kex_ignore : strictKexPacketAllow false true true = true := rfl

theorem clean_rejects_terrapin_ignore : strictKexPacketAllow true true true = false := rfl

theorem spec_satisfiable : ∃ fn, StrictKexGuardSafe fn :=
  ⟨strictKexPacketAllow, strictKexGuard_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H06
