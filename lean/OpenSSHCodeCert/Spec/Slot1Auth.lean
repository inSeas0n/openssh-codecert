/-
  OpenSSHCodeCert.Spec.Slot1Auth — Tier-2 Executable Models & Golden Vectors (H01–H04)
  Target: openssh/openssh-portable tag `V_10_6_P2` (`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Consumes `ConstellationCore.ByteSec` and `ConstellationCore.Protocol`.

  GoldenVector Field Mapping (`slot = "slot1_auth"`):
  - H01 (`CVE-2026-123158`, `auth-passwd.c` `sys_auth_passwd`):
      `p_int1`  = `hashLen` (`strlen(pw_password) == p_str1.length`)
      `p_bool1` = `bothEmpty` (`pw_password == "" && password == ""`)
      `p_bool2` = `cryptOk` (`xcrypt(password, salt) != NULL`)
      `p_bool3` = `hashEq` (`strcmp(encrypted_password, pw_password) == 0`)
      `p_str1`  = stored `pw_password` hash string (exact length `p_int1`)
      `p_str2`  = candidate `password` string
      `expected_accept` = `passwdHashFloorCheck hashLen bothEmpty cryptOk hashEq`
  - H02 (`CVE-2026-106586`, `auth-options.c` `sshauthopt_merge`):
      `p_bool1` = `primRestr` (`primary->restricted == 1`)
      `p_bool2` = `addRestr` (`additional->restricted == 1`)
      `p_bool3` = orthogonal `require_verify` flag for harness coverage
      `p_int1`  = orthogonal `permit_pty_flag` (`0`/`1`) for harness coverage
      `expected_accept` = `authOptRestrictMerge primRestr addRestr` (`ret->restricted == 1`)
  - H03 (`CVE-2026-106587`, `servconf.c` `copy_set_server_options`):
      `p_int1`  = `fieldId` (`0` = `authorized_principals_file`, `1` = `trusted_user_ca_keys`, `2` = `banner`)
      `p_bool1` = `isNone` (input string is `"none"`)
      `p_bool2` = `isUnset` (input pointer is `NULL`)
      `p_str1`  = input string value (`"none"`, `"__NULL__"`, or concrete path)
      `p_str2`  = field name (`"authorized_principals_file"`, `"trusted_user_ca_keys"`, `"banner"`)
      `expected_accept` = `servconfNoneClearCheck fieldId isNone isUnset` (`true` iff cleared to `NULL`)
  - H04 (`CVE-2026-73283`, `serverloop.c` `server_request_tun`):
      `p_int1`  = `permitMask` (`0`=NO, `1`=POINTOPOINT, `2`=ETHERNET, `3`=YES)
      `p_int2`  = `reqMode` (`1`=POINTOPOINT, `2`=ETHERNET, other=unsupported)
      `p_bool1` = `disableFwd` (`options.disable_forwarding`)
      `p_bool2` = `authRestr` (`auth_opts->restricted`)
      `expected_accept` = `serverTunCheck permitMask reqMode disableFwd authRestr`
-/
import Vendor.ConstellationCoreSingle
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.VectorSchema

namespace OpenSSHCodeCert.Spec.Slot1Auth

open OpenSSHCodeCert.Spec

/-- `MIN_PASSWORD_HASH_LEN` in `auth-passwd.c:71`. -/
def minPasswordHashLen : Nat := 4

/-- Number of preauth `CLEAR_ON_NONE` string fields modeled for `H03` (`servconf.c`). -/
def servconfPreauthFieldCount : Nat := 3

/-- H01 (`CVE-2026-123158`, `auth-passwd.c`):
    Models `sys_auth_passwd` length-floor check `strlen(pw_password) >= MIN_PASSWORD_HASH_LEN (4)`
    using `ConstellationCore.ByteSec.sliceInBounds 0 minPasswordHashLen hashLen`. -/
def passwdHashFloorCheck (hashLen : Nat) (bothEmpty cryptOk hashEq : Bool) : Bool :=
  if bothEmpty then
    true
  else
    cryptOk &&
    ConstellationCore.ByteSec.sliceInBounds 0 minPasswordHashLen hashLen &&
    hashEq

/-- H02 (`CVE-2026-106586`, `auth-options.c`):
    Models `sshauthopt_merge` `OPTFLAG_OR(restricted)` monotonic flag propagation. -/
def authOptRestrictMerge (primRestr addRestr : Bool) : Bool :=
  primRestr || addRestr

/-- Multi-layer `sshauthopt_merge` state for `ConstellationCore.Protocol` monotonicity proof. -/
structure AuthOptState where
  restricted : Bool
  layersMerged : Nat
  deriving DecidableEq, Repr

/-- Monotone restriction epoch (`0` = unrestricted, `1` = restricted). -/
def authOptRestrictEpoch (s : AuthOptState) : Nat :=
  if s.restricted then 1 else 0

/-- Transition system modeling sequential `sshauthopt_merge` composition of option layers. -/
def authOptMergeSys (initRestr : Bool) : ConstellationCore.Protocol.TransSys AuthOptState where
  init s := s = { restricted := initRestr, layersMerged := 0 }
  step s s' :=
    ∃ addRestr : Bool,
      s' = { restricted := authOptRestrictMerge s.restricted addRestr,
             layersMerged := s.layersMerged + 1 }

/-- H03 (`CVE-2026-106587`, `servconf.c`):
    Models `copy_set_server_options` / `CLEAR_ON_NONE` clearing `"none"` to `NULL` across
    `authorized_principals_file` (`0`), `trusted_user_ca_keys` (`1`), and `banner` (`2`),
    checking `fieldId < 3` via `ConstellationCore.ByteSec.sliceInBounds`. -/
def servconfNoneClearCheck (fieldId : Nat) (isNone isUnset : Bool) : Bool :=
  if ConstellationCore.ByteSec.sliceInBounds 0 (fieldId + 1) servconfPreauthFieldCount then
    isUnset || isNone
  else
    false

/-- H04 helper: exact mode-mask admissibility for `SSH_TUNMODE_POINTOPOINT` (`1`),
    `SSH_TUNMODE_ETHERNET` (`2`), and `SSH_TUNMODE_YES` (`3`). -/
def tunModePermitted : Nat → Nat → Bool
  | 1, 1 => true
  | 3, 1 => true
  | 2, 2 => true
  | 3, 2 => true
  | _, _ => false

/-- H04 (`CVE-2026-73283`, `serverloop.c`):
    Models `server_request_tun` rejecting tunnel creation under `disable_forwarding`,
    `auth_opts->restricted`, or unpermitted tunnel mode. -/
def serverTunCheck (permitMask reqMode : Nat) (disableFwd authRestr : Bool) : Bool :=
  !disableFwd && !authRestr && tunModePermitted permitMask reqMode

/-! ### Balanced Slot 1 Golden Vectors (`slot1_auth`, 36 vectors: 20 accept, 16 reject) -/

private def mkH01 (id desc : String) (hashLen : Nat) (pwHash candidate : String)
    (bothEmpty cryptOk hashEq : Bool) : GoldenVector :=
  { id := id
    caseId := "H01"
    advisoryId := "CVE-2026-123158"
    slot := "slot1_auth"
    description := desc
    expectedAccept := passwdHashFloorCheck hashLen bothEmpty cryptOk hashEq
    pInt1 := Int.ofNat hashLen
    pBool1 := bothEmpty
    pBool2 := cryptOk
    pBool3 := hashEq
    pStr1 := pwHash
    pStr2 := candidate }

private def mkH02 (id desc : String)
    (primRestr addRestr reqVerify : Bool) (permitPty : Int) : GoldenVector :=
  { id := id
    caseId := "H02"
    advisoryId := "CVE-2026-106586"
    slot := "slot1_auth"
    description := desc
    expectedAccept := authOptRestrictMerge primRestr addRestr
    pInt1 := permitPty
    pBool1 := primRestr
    pBool2 := addRestr
    pBool3 := reqVerify }

private def mkH03 (id desc : String)
    (fieldId : Nat) (isNone isUnset : Bool) (rawVal fieldName : String) : GoldenVector :=
  { id := id
    caseId := "H03"
    advisoryId := "CVE-2026-106587"
    slot := "slot1_auth"
    description := desc
    expectedAccept := servconfNoneClearCheck fieldId isNone isUnset
    pInt1 := Int.ofNat fieldId
    pBool1 := isNone
    pBool2 := isUnset
    pStr1 := rawVal
    pStr2 := fieldName }

private def mkH04 (id desc : String)
    (permitMask reqMode : Nat) (disableFwd authRestr : Bool) : GoldenVector :=
  { id := id
    caseId := "H04"
    advisoryId := "CVE-2026-73283"
    slot := "slot1_auth"
    description := desc
    expectedAccept := serverTunCheck permitMask reqMode disableFwd authRestr
    pInt1 := Int.ofNat permitMask
    pInt2 := Int.ofNat reqMode
    pBool1 := disableFwd
    pBool2 := authRestr }

/-- 36 balanced Slot 1 golden vectors (H01: 10, H02: 8, H03: 9, H04: 9). -/
def slot1GoldenVectors : List GoldenVector := [
  -- H01: auth-passwd.c sys_auth_passwd (10 vectors: 5 accept, 5 reject)
  mkH01 "H01-01" "empty_passwd_and_empty_hash_accept" 0 "" "" true false false,
  mkH01 "H01-02" "exact_floor_len_4_matching_hash_accept" 4 "abcd" "pass" false true true,
  mkH01 "H01-03" "des_crypt_len_13_matching_hash_accept" 13 "aaKNIEDOaueR6" "secret" false true true,
  mkH01 "H01-04" "md5_crypt_len_34_matching_hash_accept" 34 "$1$salt1234$1234567890123456789012" "hunter2" false true true,
  mkH01 "H01-05" "sha512_crypt_len_44_matching_hash_accept" 44 "$6$salt1234$0123456789abcdef0123456789abcdef" "strongpw" false true true,
  mkH01 "H01-06" "cve_witness_locked_star_len_1_reject" 1 "*" "any" false true true,
  mkH01 "H01-07" "short_locked_bang_star_len_2_reject" 2 "!*" "any" false true true,
  mkH01 "H01-08" "boundary_short_lk_len_3_reject" 3 "*LK" "any" false true true,
  mkH01 "H01-09" "valid_len_13_hash_mismatch_reject" 13 "aaKNIEDOaueR6" "wrong" false true false,
  mkH01 "H01-10" "valid_len_13_xcrypt_null_reject" 13 "aaKNIEDOaueR6" "err" false false true,

  -- H02: auth-options.c sshauthopt_merge restricted OR (8 vectors: 5 true, 3 false)
  mkH02 "H02-01" "cve_witness_primary_restricted_only_true" true false false 1,
  mkH02 "H02-02" "cve_witness_additional_restricted_only_true" false true false 1,
  mkH02 "H02-03" "both_layers_restricted_true" true true false 0,
  mkH02 "H02-04" "primary_restricted_with_req_verify_true" true false true 1,
  mkH02 "H02-05" "additional_restricted_with_req_verify_true" false true true 0,
  mkH02 "H02-06" "neither_restricted_plain_false" false false false 1,
  mkH02 "H02-07" "neither_restricted_req_verify_false" false false true 1,
  mkH02 "H02-08" "neither_restricted_nopty_false" false false false 0,

  -- H03: servconf.c copy_set_server_options CLEAR_ON_NONE (9 vectors: 6 true, 3 false)
  mkH03 "H03-01" "cve_witness_auth_principals_none_cleared" 0 true false "none" "authorized_principals_file",
  mkH03 "H03-02" "trusted_user_ca_keys_none_cleared" 1 true false "none" "trusted_user_ca_keys",
  mkH03 "H03-03" "banner_none_cleared" 2 true false "none" "banner",
  mkH03 "H03-04" "auth_principals_unset_null_cleared" 0 false true "__NULL__" "authorized_principals_file",
  mkH03 "H03-05" "trusted_user_ca_keys_unset_null_cleared" 1 false true "__NULL__" "trusted_user_ca_keys",
  mkH03 "H03-06" "banner_unset_null_cleared" 2 false true "__NULL__" "banner",
  mkH03 "H03-07" "auth_principals_concrete_path_kept" 0 false false "/etc/ssh/principals" "authorized_principals_file",
  mkH03 "H03-08" "trusted_user_ca_keys_concrete_path_kept" 1 false false "/etc/ssh/ca.pub" "trusted_user_ca_keys",
  mkH03 "H03-09" "banner_concrete_path_kept" 2 false false "/etc/issue.net" "banner",

  -- H04: serverloop.c server_request_tun (9 vectors: 4 accept, 5 reject)
  mkH04 "H04-01" "ptp_mask_ptp_req_unrestricted_accept" 1 1 false false,
  mkH04 "H04-02" "eth_mask_eth_req_unrestricted_accept" 2 2 false false,
  mkH04 "H04-03" "yes_mask_ptp_req_unrestricted_accept" 3 1 false false,
  mkH04 "H04-04" "yes_mask_eth_req_unrestricted_accept" 3 2 false false,
  mkH04 "H04-05" "cve_witness_yes_mask_ptp_restricted_reject" 3 1 false true,
  mkH04 "H04-06" "yes_mask_eth_disable_fwd_reject" 3 2 true false,
  mkH04 "H04-07" "ptp_mask_eth_req_mismatch_reject" 1 2 false false,
  mkH04 "H04-08" "no_mask_ptp_req_reject" 0 1 false false,
  mkH04 "H04-09" "yes_mask_invalid_mode_99_reject" 3 99 false false
]

end OpenSSHCodeCert.Spec.Slot1Auth
