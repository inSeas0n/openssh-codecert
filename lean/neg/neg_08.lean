/-
  neg_08 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `hostKeyVerifyRcAccept` accepts `SSH_ERR_ALLOC_FAIL` (`-2`).
-/
import OpenSSHCodeCert

theorem neg_08_false_alloc_fail_hostkey_accept :
    OpenSSHCodeCert.Spec.Slot2Transport.hostKeyVerifyRcAccept (-2) = true := by
  decide
