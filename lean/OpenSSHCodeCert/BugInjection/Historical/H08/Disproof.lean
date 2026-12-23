/-
  OpenSSHCodeCert.BugInjection.Historical.H08.Disproof — Reverted H08 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H08.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H08

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ HostKeyVerifyRcSafe buggyHostKeyVerifyRc := by
  intro hSafe
  have hReject := (hSafe witnessAllocFailRc).2 witness_rc_ne_zero
  rw [buggy_accepts_alloc_fail] at hReject
  exact Bool.noConfusion hReject

end OpenSSHCodeCert.BugInjection.Historical.H08
