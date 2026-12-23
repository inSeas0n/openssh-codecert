/-
  neg_02 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `authOptRestrictMerge` drops `restricted = true` from primary options.
-/
import OpenSSHCodeCert

theorem neg_02_false_restrict_dropped :
    OpenSSHCodeCert.Spec.Slot1Auth.authOptRestrictMerge true false = false := by
  decide
