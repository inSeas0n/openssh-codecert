/-
  neg_06 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `strictKexPacketAllow` accepts extraneous `IGNORE` during initial strict KEX.
-/
import OpenSSHCodeCert

theorem neg_06_false_terrapin_ignore_accept :
    OpenSSHCodeCert.Spec.Slot2Transport.strictKexPacketAllow true true true = true := by
  decide
