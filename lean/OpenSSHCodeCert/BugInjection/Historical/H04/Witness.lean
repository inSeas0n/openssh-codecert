/-
  OpenSSHCodeCert.BugInjection.Historical.H04.Witness — Reverted H04 (CVE-2026-73283)
  Models `serverloop.c` `server_request_tun` omitting the `auth_opts->restricted` guard.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H04

open OpenSSHCodeCert.Spec.Slot1Auth

/-- Reverted `serverloop.c` model: omits `|| auth_opts->restricted` in `server_request_tun`. -/
def buggyServerTun (permitMask reqMode : Nat) (disableFwd _authRestr : Bool) : Bool :=
  !disableFwd && tunModePermitted permitMask reqMode

theorem buggy_accepts_restricted_tun :
    buggyServerTun 3 1 false true = true := rfl

theorem clean_rejects_restricted_tun :
    serverTunCheck 3 1 false true = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H04
