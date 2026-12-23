/-
  neg_03 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `servconfNoneClearCheck` fails to clear `"none"` for `authorized_principals_file`.
-/
import OpenSSHCodeCert

theorem neg_03_false_none_not_cleared :
    OpenSSHCodeCert.Spec.Slot1Auth.servconfNoneClearCheck 0 true false = false := by
  decide
