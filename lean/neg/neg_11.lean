/-
  neg_11 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `certPrincipalsCheck` accepts empty principal list (`nPrincipals = 0`).
-/
import OpenSSHCodeCert

theorem neg_11_false_empty_principals_accept :
    OpenSSHCodeCert.Spec.Slot3Crypto.certPrincipalsCheck false false 1000 2000 1500 0 true = true := by
  decide
