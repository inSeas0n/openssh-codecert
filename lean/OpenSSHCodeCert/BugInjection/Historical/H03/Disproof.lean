/-
  OpenSSHCodeCert.BugInjection.Historical.H03.Disproof — Reverted H03 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.BugInjection.Historical.H03.Witness

namespace OpenSSHCodeCert.BugInjection.Historical.H03

open OpenSSHCodeCert.Spec

theorem buggy_not_safe : ¬ ServconfNoneClearSafe buggyServconfNoneClear := by
  intro hSafe
  have hClear := (hSafe witnessFieldId true false witness_field_valid).1 (Or.inr rfl)
  rw [buggy_retains_none_literal] at hClear
  exact Bool.noConfusion hClear

end OpenSSHCodeCert.BugInjection.Historical.H03
