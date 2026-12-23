/-
  OpenSSHCodeCert.BugInjection.Historical.H10.Witness — Reverted H10 (CVE-2026-35386)
  Models `readconf.c` `ssh_valid_ruser` omitting the `isspace(s[i]) && s[i+1] == '-'` guard.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H10

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto

/-- Reverted `readconf.c` tail loop: omits the whitespace-followed-by-`'-'` check. -/
def buggyValidRuserTail : List Nat → Bool
  | [] => true
  | b :: rest =>
    !isAsciiCtrlBool b &&
    !isShellMetaBool b &&
    buggyValidRuserTail rest

/-- Reverted `readconf.c` `ssh_valid_ruser`: allows `"a -o"` option injection after space. -/
def buggyValidRuser : List Nat → Bool
  | [] => true
  | b :: rest => decide (b ≠ 45) && buggyValidRuserTail (b :: rest)

/-- Witness username `"a -o"` (`[97, 32, 45, 111]`) containing space immediately before `'-'`. -/
def witnessSpaceHyphen : List Nat := [97, 32, 45, 111]

theorem witness_invalid_ruser : ¬ validRuserSpec witnessSpaceHyphen :=
  fun h => h.2.2.2.2.2.2.1 ⟨Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))), rfl⟩

theorem buggy_accepts_space_hyphen :
    buggyValidRuser witnessSpaceHyphen = true := rfl

theorem clean_rejects_space_hyphen :
    validRuserCheck witnessSpaceHyphen = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H10
