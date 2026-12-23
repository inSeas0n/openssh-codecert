/-
  neg_12 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `lockedAgentExtCheck` permits `"query"` (`1`) while agent is locked.
-/
import OpenSSHCodeCert

theorem neg_12_false_locked_agent_query :
    OpenSSHCodeCert.Spec.Slot3Crypto.lockedAgentExtCheck true 1 = true := by
  decide
