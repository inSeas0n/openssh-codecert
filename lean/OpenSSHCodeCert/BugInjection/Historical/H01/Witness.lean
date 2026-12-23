/-
  OpenSSHCodeCert.BugInjection.Historical.H01.Witness — Reverted H01 (CVE-2026-123158)
  Models `auth-passwd.c` `sys_auth_passwd` without `strlen(pw_password) >= MIN_PASSWORD_HASH_LEN`.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H01

open OpenSSHCodeCert.Spec.Slot1Auth

/-- Reverted `auth-passwd.c` model: omits the `MIN_PASSWORD_HASH_LEN (4)` floor check. -/
def buggyPasswdHashFloor (_hashLen : Nat) (bothEmpty cryptOk hashEq : Bool) : Bool :=
  if bothEmpty then true else cryptOk && hashEq

/-- Locked-account 1-byte hash `"*"` (`strlen = 1 < 4`). -/
def witnessLockedHashLen : Nat := 1

theorem witness_len_lt_floor : witnessLockedHashLen < minPasswordHashLen := by
  decide

theorem buggy_accepts_locked_hash :
    buggyPasswdHashFloor witnessLockedHashLen false true true = true := rfl

theorem clean_rejects_locked_hash :
    passwdHashFloorCheck witnessLockedHashLen false true true = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H01
