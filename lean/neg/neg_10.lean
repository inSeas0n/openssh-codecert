/-
  neg_10 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `validRuserCheck` accepts whitespace-followed hyphen (`"a -o"`).
-/
import OpenSSHCodeCert

theorem neg_10_false_ruser_space_hyphen :
    OpenSSHCodeCert.Spec.Slot3Crypto.validRuserCheck [97, 32, 45, 111] = true := by
  decide
