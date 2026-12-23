/-
  OpenSSHCodeCert.Spec.VectorSchema — Canonical Golden-Vector JSON Schema
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports).
  Every golden vector is emitted live by `lean/EmitGoldenVectors.lean` and consumed
  verbatim over stdin (`--eval-vectors`) by the three WSL2 clang-18 ASan+UBSan
  C11 slot harnesses (`c11_slot1_auth.c`, `c11_slot2_transport.c`, `c11_slot3_crypto.c`).
-/

namespace OpenSSHCodeCert.Spec

/-- Structured parameter bag for a single Lean-to-C11 parity vector. -/
structure GoldenVector where
  id : String
  caseId : String
  advisoryId : String
  slot : String
  description : String
  expectedAccept : Bool
  pInt1 : Int := 0
  pInt2 : Int := 0
  pInt3 : Int := 0
  pInt4 : Int := 0
  pBool1 : Bool := false
  pBool2 : Bool := false
  pBool3 : Bool := false
  pStr1 : String := ""
  pStr2 : String := ""
  deriving Repr, DecidableEq

/-- Escape a string safely for JSON serialization (LF-clean, no bare CR). -/
def jsonEscape (s : String) : String :=
  let rec go : List Char → List Char
    | [] => []
    | c :: cs =>
      if c == '"' then '\\' :: '"' :: go cs
      else if c == '\\' then '\\' :: '\\' :: go cs
      else if c == '\n' then '\\' :: 'n' :: go cs
      else if c == '\r' then '\\' :: 'r' :: go cs
      else if c == '\t' then '\\' :: 't' :: go cs
      else c :: go cs
  String.ofList (go s.toList)

def jsonBool (b : Bool) : String :=
  if b then "true" else "false"

def jsonStr (s : String) : String :=
  "\"" ++ jsonEscape s ++ "\""

/-- Render a single `GoldenVector` as a compact canonical JSON object. -/
def GoldenVector.toJson (v : GoldenVector) : String :=
  "    {" ++
  "\"id\": " ++ jsonStr v.id ++ ", " ++
  "\"case_id\": " ++ jsonStr v.caseId ++ ", " ++
  "\"advisory_id\": " ++ jsonStr v.advisoryId ++ ", " ++
  "\"slot\": " ++ jsonStr v.slot ++ ", " ++
  "\"description\": " ++ jsonStr v.description ++ ", " ++
  "\"expected_accept\": " ++ jsonBool v.expectedAccept ++ ", " ++
  "\"p_int1\": " ++ toString v.pInt1 ++ ", " ++
  "\"p_int2\": " ++ toString v.pInt2 ++ ", " ++
  "\"p_int3\": " ++ toString v.pInt3 ++ ", " ++
  "\"p_int4\": " ++ toString v.pInt4 ++ ", " ++
  "\"p_bool1\": " ++ jsonBool v.pBool1 ++ ", " ++
  "\"p_bool2\": " ++ jsonBool v.pBool2 ++ ", " ++
  "\"p_bool3\": " ++ jsonBool v.pBool3 ++ ", " ++
  "\"p_str1\": " ++ jsonStr v.pStr1 ++ ", " ++
  "\"p_str2\": " ++ jsonStr v.pStr2 ++
  "}"

end OpenSSHCodeCert.Spec
