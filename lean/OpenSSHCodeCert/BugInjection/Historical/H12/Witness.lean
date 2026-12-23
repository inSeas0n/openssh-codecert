/-
  OpenSSHCodeCert.BugInjection.Historical.H12.Witness — Reverted H12 (CVE-2026-73281)
  Models `ssh-agent.c` `process_extension` omitting `else if (locked)`, permitting `query` while locked.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H12

open OpenSSHCodeCert.Spec.Slot3Crypto

/-- Reverted `ssh-agent.c` model: allows `query` (`1`) even when the agent is locked. -/
def buggyLockedAgentExt (_isLocked : Bool) : Nat → Bool
  | 0 => true
  | 1 => true
  | _ + 2 => false

theorem witness_query_ne_zero : (1 : Nat) ≠ 0 := by
  decide

theorem buggy_accepts_locked_query :
    buggyLockedAgentExt true 1 = true := rfl

theorem clean_rejects_locked_query :
    lockedAgentExtCheck true 1 = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H12
