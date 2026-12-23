/-
  OpenSSHCodeCert.BugInjection.Historical.H09.Witness — Reverted H09 (CVE-2025-61985)
  Models `misc.c` `urldecode` omitting the `|| ch == 0` guard, allowing `%00` NUL injection.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot3Crypto

namespace OpenSSHCodeCert.BugInjection.Historical.H09

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot3Crypto

/-- Single-step structural state machine for reverted `misc.c` `urldecode` (omits `ch == 0` check). -/
def buggyUrlDecodeAux : Nat → List Nat → Bool
  | 0, [] => true
  | 0, b :: rest =>
    if ConstellationCore.ByteSec.isNullByte b then
      false
    else if decide (b = 37) then
      buggyUrlDecodeAux 1 rest
    else
      buggyUrlDecodeAux 0 rest
  | 1, [] => false
  | 1, h1 :: rest =>
    match hexVal h1 with
    | some v1 => buggyUrlDecodeAux (v1 + 2) rest
    | none => false
  | _ + 2, [] => false
  | _ + 2, h2 :: rest =>
    match hexVal h2 with
    | some _ => buggyUrlDecodeAux 0 rest
    | none => false

/-- Reverted `misc.c` model: accepts `%00` decoded NUL byte (`ch == 0` check removed). -/
def buggyUrlDecode (bs : List Nat) : Bool :=
  buggyUrlDecodeAux 0 bs

/-- Witness URI component `"a%00b"` (`[97, 37, 48, 48, 98]`). -/
def witnessPercentNul : List Nat := [97, 37, 48, 48, 98]

theorem witness_invalid_url : ¬ validUrlBytes witnessPercentNul :=
  fun h => h.1 rfl

theorem buggy_accepts_percent_nul :
    buggyUrlDecode witnessPercentNul = true := rfl

theorem clean_rejects_percent_nul :
    urlDecodeCheck witnessPercentNul = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H09
