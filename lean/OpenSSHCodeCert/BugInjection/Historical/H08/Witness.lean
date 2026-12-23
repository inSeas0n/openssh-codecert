/-
  OpenSSHCodeCert.BugInjection.Historical.H08.Witness — Reverted H08 (CVE-2025-26465)
  Models `sshconnect2.c` `verify_host_key_callback` checking `rc == -1` instead of `rc != 0`,
  erroneously accepting `SSH_ERR_ALLOC_FAIL` (`-2`) as a verified host key.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H08

open OpenSSHCodeCert.Spec.Slot2Transport

/-- Reverted `sshconnect2.c` model: rejects only `-1`, letting `-2` (`SSH_ERR_ALLOC_FAIL`) pass. -/
def buggyHostKeyVerifyRc : Int → Bool
  | Int.ofNat _ => true
  | Int.negSucc 0 => false
  | Int.negSucc (Nat.succ _) => true

/-- `SSH_ERR_ALLOC_FAIL` (`-2`) returned by `verify_host_key` under memory exhaustion. -/
def witnessAllocFailRc : Int := -2

theorem witness_rc_ne_zero : witnessAllocFailRc ≠ 0 := by
  decide

theorem buggy_accepts_alloc_fail :
    buggyHostKeyVerifyRc witnessAllocFailRc = true := rfl

theorem clean_rejects_alloc_fail :
    hostKeyVerifyRcAccept witnessAllocFailRc = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H08
