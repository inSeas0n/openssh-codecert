/-
  OpenSSHCodeCert.BugInjection.Historical.H03.Witness — Reverted H03 (CVE-2026-106587)
  Models `servconf.c` `copy_set_server_options` omitting `CLEAR_ON_NONE` on preauth string fields.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H03

open OpenSSHCodeCert.Spec.Slot1Auth

/-- Reverted `servconf.c` model: fails to clear literal `"none"` to `NULL`. -/
def buggyServconfNoneClear (fieldId : Nat) (_isNone isUnset : Bool) : Bool :=
  if ConstellationCore.ByteSec.sliceInBounds 0 (fieldId + 1) servconfPreauthFieldCount then
    isUnset
  else
    false

/-- Preauth field `0` (`authorized_principals_file`). -/
def witnessFieldId : Nat := 0

theorem witness_field_valid : witnessFieldId < 3 := by
  decide

theorem buggy_retains_none_literal :
    buggyServconfNoneClear witnessFieldId true false = false := rfl

theorem clean_clears_none_literal :
    servconfNoneClearCheck witnessFieldId true false = true := rfl

end OpenSSHCodeCert.BugInjection.Historical.H03
