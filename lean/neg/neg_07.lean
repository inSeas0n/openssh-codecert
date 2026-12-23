/-
  neg_07 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `disableForwardingCheck` permits forwarding when `options.disable_forwarding = true`.
-/
import OpenSSHCodeCert

theorem neg_07_false_disable_forwarding_bypass :
    OpenSSHCodeCert.Spec.Slot2Transport.disableForwardingCheck true true true = true := by
  decide
