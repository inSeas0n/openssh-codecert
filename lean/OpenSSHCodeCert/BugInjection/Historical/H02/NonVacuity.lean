/-
  OpenSSHCodeCert.BugInjection.Historical.H02.NonVacuity — Clean Model Non-Vacuity (CVE-2026-106586)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Proofs.Slot1Auth

namespace OpenSSHCodeCert.BugInjection.Historical.H02

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot1Auth

theorem clean_accepts_primary_restricted : authOptRestrictMerge true false = true := rfl

theorem clean_accepts_additional_restricted : authOptRestrictMerge false true = true := rfl

theorem clean_accepts_both_restricted : authOptRestrictMerge true true = true := rfl

theorem clean_rejects_neither_restricted : authOptRestrictMerge false false = false := rfl

theorem spec_satisfiable : ∃ fn, AuthOptRestrictMergeSafe fn :=
  ⟨authOptRestrictMerge, authOptRestrictMerge_safe⟩

end OpenSSHCodeCert.BugInjection.Historical.H02
