/-
  neg_04 — Negative Control (MUST FAIL under Lean 4.37.0 kernel)
  Falsely asserts `serverTunCheck` accepts tunnel creation when `auth_opts->restricted = true`.
-/
import OpenSSHCodeCert

theorem neg_04_false_restricted_tun_accept :
    OpenSSHCodeCert.Spec.Slot1Auth.serverTunCheck 3 1 false true = true := by
  decide
