/-
  neg_05 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `preauthPingReplyAllowed` sends PONG during preauth (`afterAuth = false`).
-/
import OpenSSHCodeCert

theorem neg_05_false_preauth_ping_reply :
    OpenSSHCodeCert.Spec.Slot2Transport.preauthPingReplyAllowed false false = true := by
  decide
