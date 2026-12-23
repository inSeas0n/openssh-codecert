/-
  OpenSSHCodeCert.BugInjection.Historical.H02.Witness — Reverted H02 (CVE-2026-106586)
  Models `auth-options.c` `sshauthopt_merge` without `OPTFLAG_OR(restricted)`.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H02

open OpenSSHCodeCert.Spec.Slot1Auth

/-- Reverted `auth-options.c` model: omits `OPTFLAG_OR(restricted)`, leaving `ret->restricted = 0`. -/
def buggyAuthOptRestrictMerge (_primRestr _addRestr : Bool) : Bool := false

theorem buggy_drops_primary_restricted :
    buggyAuthOptRestrictMerge true false = false := rfl

theorem clean_keeps_primary_restricted :
    authOptRestrictMerge true false = true := rfl

theorem buggy_drops_additional_restricted :
    buggyAuthOptRestrictMerge false true = false := rfl

theorem clean_keeps_additional_restricted :
    authOptRestrictMerge false true = true := rfl

end OpenSSHCodeCert.BugInjection.Historical.H02
