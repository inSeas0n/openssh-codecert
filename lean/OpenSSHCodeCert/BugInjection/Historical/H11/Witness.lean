/-
  OpenSSHCodeCert.BugInjection.Historical.H11.Witness — Reverted H11 (CVE-2024-7594)
  Models `sshkey.c` `sshkey_cert_check_authority` treating `nprincipals == 0` as wildcard accept.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H11

open OpenSSHCodeCert.Spec.Slot3Crypto

/-- Reverted `sshkey.c` model: fails open when `nPrincipals == 0` (wildcard principal bypass). -/
def buggyCertPrincipalsCheck
    (wantHost isHostCert : Bool)
    (validAfter validBefore verifyTime nPrincipals : Nat)
    (nameMatches : Bool) : Bool :=
  (wantHost == isHostCert) &&
  decide (validAfter ≤ verifyTime) &&
  decide (verifyTime < validBefore) &&
  (if nPrincipals == 0 then true else nameMatches)

theorem buggy_accepts_empty_principals :
    buggyCertPrincipalsCheck false false 1000 2000 1500 0 false = true := rfl

theorem clean_rejects_empty_principals :
    certPrincipalsCheck false false 1000 2000 1500 0 false = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H11
