/-
  OpenSSHCodeCert.BugInjection.Historical.H04.NonVacuity — Clean Model Non-Vacuity (CVE-2026-73283)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H04

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot1Auth

theorem clean_accepts_ptp_unrestricted : serverTunCheck 1 1 false false = true := rfl

theorem clean_accepts_eth_yes : serverTunCheck 3 2 false false = true := rfl

theorem clean_rejects_restricted : serverTunCheck 3 1 false true = false := rfl

theorem clean_rejects_disable_fwd : serverTunCheck 3 1 true false = false := rfl

theorem spec_satisfiable : ∃ fn, ServerTunRestrictSafe fn :=
  ⟨serverTunCheck, serverTun_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H04
