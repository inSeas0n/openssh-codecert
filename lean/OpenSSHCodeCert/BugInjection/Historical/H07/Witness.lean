/-
  OpenSSHCodeCert.BugInjection.Historical.H07.Witness — Reverted H07 (CVE-2025-32728)
  Models `session.c` omitting `options.disable_forwarding` in agent/X11 forwarding guards.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H07

open OpenSSHCodeCert.Spec.Slot2Transport

/-- Reverted `session.c` model: ignores `options.disable_forwarding`. -/
def buggyDisableForwarding (keyPermits srvAllows _disableFwd : Bool) : Bool :=
  keyPermits && srvAllows

theorem buggy_ignores_disable_forwarding :
    buggyDisableForwarding true true true = true := rfl

theorem clean_enforces_disable_forwarding :
    disableForwardingCheck true true true = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H07
