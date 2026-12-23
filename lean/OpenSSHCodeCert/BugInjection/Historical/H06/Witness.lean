/-
  OpenSSHCodeCert.BugInjection.Historical.H06.Witness — Reverted H06 (CVE-2023-48795)
  Models pre-Terrapin `packet.c` implicitly accepting extraneous transport messages during initial KEX.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H06

open OpenSSHCodeCert.Spec.Slot2Transport

/-- Reverted `packet.c` model: omits `(kex->flags & KEX_INITIAL) && kex->kex_strict` rejection. -/
def buggyStrictKexPacketAllow (_isInitialKex _strictKex _isExtraneous : Bool) : Bool := true

theorem buggy_accepts_initial_strict_ignore :
    buggyStrictKexPacketAllow true true true = true := rfl

theorem clean_rejects_initial_strict_ignore :
    strictKexPacketAllow true true true = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H06
