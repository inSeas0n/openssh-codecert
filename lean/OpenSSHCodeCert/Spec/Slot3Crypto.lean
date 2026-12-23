/-
  OpenSSHCodeCert.Spec.Slot3Crypto — Tier-2 Executable Models & Golden Vectors (H09–H12)
  Target: openssh/openssh-portable tag `V_10_6_P2` (`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Consumes `ConstellationCore.ByteSec`, `ConstellationCore.CryptoPrim`, and `ConstellationCore.MemLayout`.

  GoldenVector Field Mapping (`slot = "slot3_crypto"`):
  - H09 (`CVE-2025-61985`, `misc.c` `urldecode`):
      `p_str1`  = URL-encoded ASCII input string (printable ASCII, including `%00` / malformed `%`)
      `p_int1`  = byte length of `p_str1`
      `expected_accept` = `urlDecodeCheck (asciiBytes p_str1)` (`true` iff `urldecode` succeeds non-NULL)
  - H10 (`CVE-2026-35386`, `readconf.c` `ssh_valid_ruser`):
      `p_str1`  = candidate remote username string (printable ASCII verbatim, or `"__HEX__:<hex>"`
                  for inputs containing ASCII control bytes such as `0x01` or `0x7f`, decoded by `c11_common.h`)
      `p_int1`  = decoded raw byte length
      `expected_accept` = `validRuserCheck rawBytes`
  - H11 (`CVE-2024-7594`, `sshkey.c` `sshkey_cert_check_authority`):
      `p_bool1` = `wantHost` (`true` = expect `SSH2_CERT_TYPE_HOST`, `false` = expect `SSH2_CERT_TYPE_USER`)
      `p_bool2` = `isHostCert` (`true` = cert is host cert, `false` = cert is user cert)
      `p_bool3` = `nameMatches` (`true` iff requested name matches a listed principal)
      `p_int1`  = `validAfter` (`uint64_t` epoch)
      `p_int2`  = `validBefore` (`uint64_t` epoch)
      `p_int3`  = `verifyTime` (`uint64_t` epoch)
      `p_int4`  = `nPrincipals` (count of cert principals; `0` MUST fail closed)
      `p_str1`  = requested principal name
      `p_str2`  = comma-separated certificate principals (`""` when `nPrincipals == 0`)
      `expected_accept` = `certPrincipalsCheck wantHost isHostCert validAfter validBefore verifyTime nPrincipals nameMatches`
  - H12 (`CVE-2026-73281`, `ssh-agent.c` `process_extension`):
      `p_bool1` = `isLocked` (`locked != 0`)
      `p_int1`  = `extKind` (`0` = `"session-bind@openssh.com"`, `1` = `"query"`, `>= 2` = unknown/unsupported)
      `p_int2`  = forwarding context tag (`0` = direct, `1` = forwarded)
      `p_str1`  = extension name string
      `expected_accept` = `lockedAgentExtCheck isLocked extKind`
-/
import Vendor.ConstellationCoreSingle
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.VectorSchema

namespace OpenSSHCodeCert.Spec.Slot3Crypto

open OpenSSHCodeCert.Spec

/-- Single-step structural state machine for `urlDecodeCheck` (0 `WellFounded`, 0 `Classical.choice`). -/
def urlDecodeCheckAux : Nat → List Nat → Bool
  | 0, [] => true
  | 0, b :: rest =>
    if ConstellationCore.ByteSec.isNullByte b then
      false
    else if decide (b = 37) then
      urlDecodeCheckAux 1 rest
    else
      urlDecodeCheckAux 0 rest
  | 1, [] => false
  | 1, h1 :: rest =>
    match hexVal h1 with
    | some v1 => urlDecodeCheckAux (v1 + 2) rest
    | none => false
  | _ + 2, [] => false
  | v1 + 2, h2 :: rest =>
    match hexVal h2 with
    | some v2 => !ConstellationCore.ByteSec.isNullByte (v1 * 16 + v2) && urlDecodeCheckAux 0 rest
    | none => false

/-- H09 (`CVE-2025-61985`, `misc.c`):
    Models `urldecode`: rejects raw NUL bytes, truncated/malformed `%` escapes,
    and percent-encoded NUL (`%00`) via `ConstellationCore.ByteSec.isNullByte`. -/
def urlDecodeCheck (bs : List Nat) : Bool :=
  urlDecodeCheckAux 0 bs

/-- Executable ASCII control-byte predicate (`0..31` or `127`) built directly on
    `ConstellationCore.ByteSec.isHeaderCtl` (`(b < 32 ∧ b ≠ 9) ∨ b = 127`) plus HT (`9`). -/
def isAsciiCtrlBool (b : Nat) : Bool :=
  ConstellationCore.ByteSec.isHeaderCtl b || decide (b = 9)

/-- Executable ASCII whitespace predicate (`\t`, `\n`, `\v`, `\f`, `\r`, `' '`). -/
def isAsciiSpaceBool (b : Nat) : Bool :=
  decide (b = 9 ∨ b = 10 ∨ b = 11 ∨ b = 12 ∨ b = 13 ∨ b = 32)

/-- Executable shell-metacharacter predicate matching `strchr("'`\";&<>|(){}$\\", c)` in `readconf.c:3464`. -/
def isShellMetaBool (b : Nat) : Bool :=
  decide (b = 39 ∨ b = 96 ∨ b = 34 ∨ b = 59 ∨ b = 38 ∨ b = 60 ∨ b = 62 ∨
          b = 124 ∨ b = 40 ∨ b = 41 ∨ b = 123 ∨ b = 125 ∨ b = 36 ∨ b = 92)

/-- Tail loop of `ssh_valid_ruser` (`readconf.c:3461-3469`). -/
def validRuserTailCheck : List Nat → Bool
  | [] => true
  | b :: rest =>
    !isAsciiCtrlBool b &&
    !isShellMetaBool b &&
    (match rest with
     | [] => true
     | nxt :: _ => !(isAsciiSpaceBool b && decide (nxt = 45))) &&
    validRuserTailCheck rest

/-- H10 (`CVE-2026-35386`, `readconf.c`):
    Models `ssh_valid_ruser`: rejects leading `'-'`, ASCII control bytes,
    shell metacharacters, and whitespace followed by `'-'`. -/
def validRuserCheck : List Nat → Bool
  | [] => true
  | b :: rest => decide (b ≠ 45) && validRuserTailCheck (b :: rest)

/-- Maximum byte budget for certificate principal pointer table (`sshkey.c` LP64 `8`-byte slots). -/
def certMaxPrincipalsBytes : Nat := 65536

/-- Checked LP64 principal-table byte-size guard reusing `ConstellationCore.MemLayout.mulFitsBound`. -/
def certPrincipalsAllocOk (nPrincipals : Nat) : Bool :=
  ConstellationCore.MemLayout.mulFitsBound nPrincipals 8 certMaxPrincipalsBytes

/-- Checked 64-bit certificate validity window `validAfter + ttl` non-overflow guard
    reusing `ConstellationCore.CryptoPrim.addNoOverflowU64`. -/
def certValiditySpanNoOverflow (validAfter ttl : UInt64) : Bool :=
  ConstellationCore.CryptoPrim.addNoOverflowU64 validAfter ttl

/-- H11 (`CVE-2024-7594`, `sshkey.c`):
    Models `sshkey_cert_check_authority`: enforces exact cert type match,
    half-open validity window `[validAfter, validBefore)`, non-empty principals
    (`nPrincipals > 0`, fail-closed), and principal name match. -/
def certPrincipalsCheck
    (wantHost isHostCert : Bool)
    (validAfter validBefore verifyTime nPrincipals : Nat)
    (nameMatches : Bool) : Bool :=
  (wantHost == isHostCert) &&
  decide (validAfter ≤ verifyTime) &&
  decide (verifyTime < validBefore) &&
  decide (0 < nPrincipals) &&
  nameMatches

/-- H12 (`CVE-2026-73281`, `ssh-agent.c`):
    Models `process_extension`: allows `session-bind@openssh.com` (`0`) while locked,
    allows `query` (`1`) only when unlocked, and refuses all unknown extensions (`>= 2`). -/
def lockedAgentExtCheck (isLocked : Bool) : Nat → Bool
  | 0 => true
  | 1 => !isLocked
  | _ + 2 => false

/-! ### Balanced Slot 3 Golden Vectors (`slot3_crypto`, 42 vectors: 20 accept, 22 reject) -/

private def mkH09 (id desc rawUri : String) (bs : List Nat) : GoldenVector :=
  { id := id
    caseId := "H09"
    advisoryId := "CVE-2025-61985"
    slot := "slot3_crypto"
    description := desc
    expectedAccept := urlDecodeCheck bs
    pInt1 := Int.ofNat bs.length
    pStr1 := rawUri }

private def mkH10 (id desc token : String) (rawBytes : List Nat) : GoldenVector :=
  { id := id
    caseId := "H10"
    advisoryId := "CVE-2026-35386"
    slot := "slot3_crypto"
    description := desc
    expectedAccept := validRuserCheck rawBytes
    pInt1 := Int.ofNat rawBytes.length
    pStr1 := token }

private def mkH11 (id desc : String)
    (wantHost isHostCert : Bool)
    (validAfter validBefore verifyTime nPrincipals : Nat)
    (nameMatches : Bool) (reqName certPrincipals : String) : GoldenVector :=
  { id := id
    caseId := "H11"
    advisoryId := "CVE-2024-7594"
    slot := "slot3_crypto"
    description := desc
    expectedAccept := certPrincipalsCheck wantHost isHostCert validAfter validBefore verifyTime nPrincipals nameMatches
    pInt1 := Int.ofNat validAfter
    pInt2 := Int.ofNat validBefore
    pInt3 := Int.ofNat verifyTime
    pInt4 := Int.ofNat nPrincipals
    pBool1 := wantHost
    pBool2 := isHostCert
    pBool3 := nameMatches
    pStr1 := reqName
    pStr2 := certPrincipals }

private def mkH12 (id desc : String) (isLocked : Bool) (extKind : Nat) (fwdCtx : Int) (extName : String) : GoldenVector :=
  { id := id
    caseId := "H12"
    advisoryId := "CVE-2026-73281"
    slot := "slot3_crypto"
    description := desc
    expectedAccept := lockedAgentExtCheck isLocked extKind
    pInt1 := Int.ofNat extKind
    pInt2 := fwdCtx
    pBool1 := isLocked
    pStr1 := extName }

/-- 42 balanced Slot 3 golden vectors (H09: 12, H10: 12, H11: 10, H12: 8). -/
def slot3GoldenVectors : List GoldenVector := [
  -- H09: misc.c urldecode (12 vectors: 6 accept, 6 reject)
  mkH09 "H09-01" "plain_ascii_user_accept" "alice" [97, 108, 105, 99, 101],
  mkH09 "H09-02" "percent_space_escape_accept" "alice%20bob" [97, 108, 105, 99, 101, 37, 50, 48, 98, 111, 98],
  mkH09 "H09-03" "uppercase_hex_escapes_accept" "user%2Dname%5F01" [117, 115, 101, 114, 37, 50, 68, 110, 97, 109, 101, 37, 53, 70, 48, 49],
  mkH09 "H09-04" "plus_and_lowercase_hex_accept" "a+b+c%7e1" [97, 43, 98, 43, 99, 37, 55, 101, 49],
  mkH09 "H09-05" "all_escaped_ascii_abc_accept" "%41%42%43" [37, 52, 49, 37, 52, 50, 37, 52, 51],
  mkH09 "H09-06" "escaped_path_and_colon_accept" "ok%2Fpath%3A22" [111, 107, 37, 50, 70, 112, 97, 116, 104, 37, 51, 65, 50, 50],
  mkH09 "H09-07" "cve_witness_bare_percent_nul_reject" "%00" [37, 48, 48],
  mkH09 "H09-08" "cve_witness_embedded_percent_nul_reject" "alice%00bob" [97, 108, 105, 99, 101, 37, 48, 48, 98, 111, 98],
  mkH09 "H09-09" "trailing_percent_nul_reject" "user%00" [117, 115, 101, 114, 37, 48, 48],
  mkH09 "H09-10" "truncated_one_hex_escape_reject" "bad%2" [98, 97, 100, 37, 50],
  mkH09 "H09-11" "non_hex_escape_zz_reject" "bad%ZZ" [98, 97, 100, 37, 90, 90],
  mkH09 "H09-12" "dangling_trailing_percent_reject" "trailing%" [116, 114, 97, 105, 108, 105, 110, 103, 37],

  -- H10: readconf.c ssh_valid_ruser (12 vectors: 6 accept, 6 reject)
  mkH10 "H10-01" "simple_alpha_user_accept" "alice" [97, 108, 105, 99, 101],
  mkH10 "H10-02" "alnum_underscore_user_accept" "bob_123" [98, 111, 98, 95, 49, 50, 51],
  mkH10 "H10-03" "interior_hyphen_user_accept" "user-name" [117, 115, 101, 114, 45, 110, 97, 109, 101],
  mkH10 "H10-04" "at_domain_user_accept" "alice@corp.example" [97, 108, 105, 99, 101, 64, 99, 111, 114, 112, 46, 101, 120, 97, 109, 112, 108, 101],
  mkH10 "H10-05" "space_not_before_hyphen_accept" "alice bob" [97, 108, 105, 99, 101, 32, 98, 111, 98],
  mkH10 "H10-06" "dot_plus_user_accept" "ops.admin+1" [111, 112, 115, 46, 97, 100, 109, 105, 110, 43, 49],
  mkH10 "H10-07" "leading_hyphen_option_inject_reject" "-oProxyCommand=id" [45, 111, 80, 114, 111, 120, 121, 67, 111, 109, 109, 97, 110, 100, 61, 105, 100],
  mkH10 "H10-08" "cve_witness_space_hyphen_option_inject_reject" "alice -o" [97, 108, 105, 99, 101, 32, 45, 111],
  mkH10 "H10-09" "shell_semicolon_meta_reject" "alice;id" [97, 108, 105, 99, 101, 59, 105, 100],
  mkH10 "H10-10" "shell_dollar_meta_reject" "user$HOME" [117, 115, 101, 114, 36, 72, 79, 77, 69],
  mkH10 "H10-11" "ctrl_soh_byte_0x01_reject" "__HEX__:610162" [97, 1, 98],
  mkH10 "H10-12" "ctrl_del_byte_0x7f_reject" "__HEX__:757365727f" [117, 115, 101, 114, 127],

  -- H11: sshkey.c sshkey_cert_check_authority (10 vectors: 4 accept, 6 reject)
  mkH11 "H11-01" "valid_user_cert_single_principal_accept" false false 1000 2000 1500 1 true "alice" "alice",
  mkH11 "H11-02" "valid_host_cert_at_valid_after_accept" true true 1000 2000 1000 1 true "srv.example" "srv.example",
  mkH11 "H11-03" "valid_user_cert_at_valid_before_minus_1_accept" false false 1000 2000 1999 2 true "bob" "alice,bob",
  mkH11 "H11-04" "valid_host_cert_multi_principal_accept" true true 0 9999999 5000 2 true "web.local" "api.local,web.local",
  mkH11 "H11-05" "cve_witness_empty_principals_user_reject" false false 1000 2000 1500 0 false "root" "",
  mkH11 "H11-06" "empty_principals_host_even_name_true_reject" true true 1000 2000 1500 0 true "srv.example" "",
  mkH11 "H11-07" "wrong_cert_type_user_for_host_reject" true false 1000 2000 1500 1 true "srv.example" "srv.example",
  mkH11 "H11-08" "not_yet_valid_before_window_reject" false false 1000 2000 999 1 true "alice" "alice",
  mkH11 "H11-09" "expired_at_valid_before_boundary_reject" false false 1000 2000 2000 1 true "alice" "alice",
  mkH11 "H11-10" "principal_name_mismatch_reject" false false 1000 2000 1500 1 false "mallory" "alice",

  -- H12: ssh-agent.c process_extension locked guard (8 vectors: 4 accept, 4 reject)
  mkH12 "H12-01" "unlocked_session_bind_accept" false 0 0 "session-bind@openssh.com",
  mkH12 "H12-02" "locked_session_bind_direct_accept" true 0 0 "session-bind@openssh.com",
  mkH12 "H12-03" "unlocked_query_accept" false 1 0 "query",
  mkH12 "H12-04" "locked_session_bind_forwarded_accept" true 0 1 "session-bind@openssh.com",
  mkH12 "H12-05" "cve_witness_locked_query_reject" true 1 0 "query",
  mkH12 "H12-06" "locked_unknown_ext_reject" true 2 0 "unknown@example.com",
  mkH12 "H12-07" "unlocked_unknown_ext_reject" false 2 0 "unknown@example.com",
  mkH12 "H12-08" "locked_unsupported_ext_reject" true 3 0 "restrict-destination-v00@openssh.com"
]

end OpenSSHCodeCert.Spec.Slot3Crypto
