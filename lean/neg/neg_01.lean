/-
  neg_01 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `passwdHashFloorCheck` accepts a 1-byte locked hash `"*"`.
-/
import OpenSSHCodeCert

theorem neg_01_false_short_hash_accept :
    OpenSSHCodeCert.Spec.Slot1Auth.passwdHashFloorCheck 1 false true true = true := by
  decide
