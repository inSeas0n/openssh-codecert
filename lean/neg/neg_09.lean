/-
  neg_09 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `urlDecodeCheck` accepts percent-encoded NUL (`"a%00b"`).
-/
import OpenSSHCodeCert

theorem neg_09_false_urldecode_percent_nul :
    OpenSSHCodeCert.Spec.Slot3Crypto.urlDecodeCheck [97, 37, 48, 48, 98] = true := by
  decide
