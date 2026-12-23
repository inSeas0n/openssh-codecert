/-
  OpenSSHCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: openssh/openssh-portable tag `V_10_6_P2` (commit `d449e662b8b8cb20e852d8084c269af1c5e8f1`, `openssh-10.6p2`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, anti-tautology, strictly <= 5% project LOC).
-/

namespace OpenSSHCodeCert.Spec

/-- Hex digit value (0..15) for ASCII byte `b` (0 imports). -/
def hexVal (b : Nat) : Option Nat :=
  if 48 ≤ b ∧ b ≤ 57 then some (b - 48)
  else if 65 ≤ b ∧ b ≤ 70 then some (b - 55)
  else if 97 ≤ b ∧ b ≤ 102 then some (b - 87)
  else none

/-- Single-step structural state machine for `validUrlBytes` (zero `WellFounded`, zero `Classical.choice`):
    `0` = normal byte, `1` = expecting first hex digit after `%`, `v1 + 2` = expecting second hex digit
    with high nibble `v1`. -/
def validUrlBytesAux : Nat → List Nat → Prop
  | 0, [] => True
  | 0, b :: rest =>
    if b = 0 then False
    else if b = 37 then validUrlBytesAux 1 rest
    else validUrlBytesAux 0 rest
  | 1, [] => False
  | 1, h1 :: rest =>
    match hexVal h1 with
    | some v1 => validUrlBytesAux (v1 + 2) rest
    | none => False
  | _ + 2, [] => False
  | v1 + 2, h2 :: rest =>
    match hexVal h2 with
    | some v2 => (v1 * 16 + v2 ≠ 0) ∧ validUrlBytesAux 0 rest
    | none => False

/-- Independent declarative check that an encoded byte sequence contains no raw NUL,
    no malformed `%` escape, and no percent-encoded NUL (`%00`). -/
def validUrlBytes (bs : List Nat) : Prop :=
  validUrlBytesAux 0 bs

/-- ASCII control byte (`0..31` or `127`). -/
def isAsciiCtrl (b : Nat) : Prop := b < 32 ∨ b = 127

/-- ASCII whitespace byte (`\t`, `\n`, `\v`, `\f`, `\r`, `' '`). -/
def isAsciiSpace (b : Nat) : Prop :=
  b = 9 ∨ b = 10 ∨ b = 11 ∨ b = 12 ∨ b = 13 ∨ b = 32

/-- Shell metacharacters forbidden by `ssh_valid_ruser` (`'` `` ` `` `"` `;` `&` `<` `>` `|` `(` `)` `{` `}` `$` `\`). -/
def isShellMeta (b : Nat) : Prop :=
  b = 39 ∨ b = 96 ∨ b = 34 ∨ b = 59 ∨ b = 38 ∨ b = 60 ∨ b = 62 ∨
  b = 124 ∨ b = 40 ∨ b = 41 ∨ b = 123 ∨ b = 125 ∨ b = 36 ∨ b = 92

/-- Tail invariant for `ssh_valid_ruser`: no NUL/control/shell-meta and no space followed by `'-'`. -/
def validRuserTail : List Nat → Prop
  | [] => True
  | b :: rest =>
    ¬ isAsciiCtrl b ∧ ¬ isShellMeta b ∧
    (match rest with
     | [] => True
     | nxt :: _ => ¬ (isAsciiSpace b ∧ nxt = 45)) ∧
    validRuserTail rest

/-- Independent declarative specification for `ssh_valid_ruser` (`readconf.c`). -/
def validRuserSpec : List Nat → Prop
  | [] => True
  | b :: rest => b ≠ 45 ∧ validRuserTail (b :: rest)

/-- H01 (`CVE-2026-123158`, `auth-passwd.c`): `sys_auth_passwd` enforces
    `strlen(pw_password) >= MIN_PASSWORD_HASH_LEN (4)` on non-empty passwords, blocking
    short/locked hash bypass ("sshole"). -/
def PasswdHashFloorSafe (fn : Nat → Bool → Bool → Bool → Bool) : Prop :=
  ∀ hashLen bothEmpty cryptOk hashEq,
    (bothEmpty = true → fn hashLen true cryptOk hashEq = true) ∧
    (bothEmpty = false → (cryptOk = false ∨ hashLen < 4 ∨ hashEq = false) → fn hashLen false cryptOk hashEq = false) ∧
    (bothEmpty = false → cryptOk = true → 4 ≤ hashLen → hashEq = true → fn hashLen false true true = true)

/-- H02 (`CVE-2026-106586`, `auth-options.c`): `sshauthopt_merge` propagates `restricted`
    monotonically via logical OR (`OPTFLAG_OR(restricted)`). -/
def AuthOptRestrictMergeSafe (fn : Bool → Bool → Bool) : Prop :=
  ∀ primRestr addRestr,
    ((primRestr = true ∨ addRestr = true) → fn primRestr addRestr = true) ∧
    (primRestr = false → addRestr = false → fn false false = false)

/-- H03 (`CVE-2026-106587`, `servconf.c`): `copy_set_server_options` clears `"none"`
    to `NULL` for all three preauth string fields (`authorized_principals_file`,
    `trusted_user_ca_keys`, `banner`). -/
def ServconfNoneClearSafe (fn : Nat → Bool → Bool → Bool) : Prop :=
  ∀ fieldId isNone isUnset,
    fieldId < 3 →
      ((isUnset = true ∨ isNone = true) → fn fieldId isNone isUnset = true) ∧
      (isUnset = false → isNone = false → fn fieldId false false = false)

/-- H04 (`CVE-2026-73283`, `serverloop.c`): `server_request_tun` denies tunnel creation
    whenever `auth_opts->restricted`, `disable_forwarding`, or an unpermitted mode holds. -/
def ServerTunRestrictSafe (fn : Nat → Nat → Bool → Bool → Bool) : Prop :=
  ∀ permitMask reqMode disableFwd authRestr,
    let modeOk := (reqMode = 1 ∧ (permitMask = 1 ∨ permitMask = 3)) ∨
                  (reqMode = 2 ∧ (permitMask = 2 ∨ permitMask = 3))
    ((disableFwd = true ∨ authRestr = true ∨ ¬ modeOk) → fn permitMask reqMode disableFwd authRestr = false) ∧
    (disableFwd = false → authRestr = false → modeOk → fn permitMask reqMode false false = true)

/-- H05 (`CVE-2025-26466`, `packet.c`): `ssh_packet_read_poll_seqnr` suppresses
    `SSH2_MSG_PONG` replies during preauth (`!after_authentication`) or active KEX. -/
def PreauthPingDropSafe (fn : Bool → Bool → Bool) : Prop :=
  ∀ afterAuth isRekeying,
    ((afterAuth = false ∨ isRekeying = true) → fn afterAuth isRekeying = false) ∧
    (afterAuth = true → isRekeying = false → fn true false = true)

/-- H06 (`CVE-2023-48795`, `kex.c`, `packet.c`): Terrapin strict KEX rejects extraneous
    transport messages (`IGNORE`/`DEBUG`/`UNIMPLEMENTED`/`PING`) during initial KEX. -/
def StrictKexGuardSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ isInitialKex strictKex isExtraneous,
    ((isInitialKex = true ∧ strictKex = true ∧ isExtraneous = true) → fn true true true = false) ∧
    ((isInitialKex = false ∨ strictKex = false ∨ isExtraneous = false) → fn isInitialKex strictKex isExtraneous = true)

/-- H07 (`CVE-2025-32728`, `session.c`): `session_auth_agent_req` and
    `session_setup_x11fwd` enforce `options.disable_forwarding` override. -/
def DisableForwardingSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ keyPermits srvAllows disableFwd,
    ((keyPermits = false ∨ srvAllows = false ∨ disableFwd = true) → fn keyPermits srvAllows disableFwd = false) ∧
    (keyPermits = true → srvAllows = true → disableFwd = false → fn true true false = true)

/-- H08 (`CVE-2025-26465`, `sshconnect2.c`): `verify_host_key_callback` accepts iff
    `verify_host_key()` returns exactly `0`, rejecting all non-zero error codes (including `-2`). -/
def HostKeyVerifyRcSafe (fn : Int → Bool) : Prop :=
  ∀ rc, (rc = 0 → fn rc = true) ∧ (rc ≠ 0 → fn rc = false)

/-- H09 (`CVE-2025-61985`, `misc.c`): `urldecode` rejects percent-encoded NUL (`%00`)
    and malformed escapes in `ssh://` URIs. -/
def UrlDecodeNoNulSafe (fn : List Nat → Bool) : Prop :=
  ∀ bs, (validUrlBytes bs → fn bs = true) ∧ (¬ validUrlBytes bs → fn bs = false)

/-- H10 (`CVE-2026-35386`, `readconf.c`): `ssh_valid_ruser` rejects leading `'-'`,
    control bytes, shell metacharacters, and whitespace-followed `'-'`. -/
def ValidRuserSafe (fn : List Nat → Bool) : Prop :=
  ∀ bs, (validRuserSpec bs → fn bs = true) ∧ (¬ validRuserSpec bs → fn bs = false)

/-- H11 (`CVE-2024-7594`, `sshkey.c`): `sshkey_cert_check_authority` rejects wrong cert
    type, out-of-window timestamps, empty principals (`nPrincipals = 0`), and unmatched names. -/
def CertPrincipalsFailClosedSafe (fn : Bool → Bool → Nat → Nat → Nat → Nat → Bool → Bool) : Prop :=
  ∀ wantHost isHostCert validAfter validBefore verifyTime nPrincipals nameMatches,
    ((wantHost ≠ isHostCert ∨ verifyTime < validAfter ∨ validBefore ≤ verifyTime ∨ nPrincipals = 0 ∨ nameMatches = false) →
      fn wantHost isHostCert validAfter validBefore verifyTime nPrincipals nameMatches = false) ∧
    (wantHost = isHostCert → validAfter ≤ verifyTime → verifyTime < validBefore → 0 < nPrincipals → nameMatches = true →
      fn wantHost isHostCert validAfter validBefore verifyTime nPrincipals true = true)

/-- H12 (`CVE-2026-73281`, `ssh-agent.c`): `process_extension` allows
    `session-bind@openssh.com` (`0`) while locked and refuses all other extensions (`query` `1`, unknown `>= 2`). -/
def LockedAgentExtSafe (fn : Bool → Nat → Bool) : Prop :=
  ∀ isLocked extKind,
    (extKind = 0 → fn isLocked 0 = true) ∧
    (isLocked = true → extKind ≠ 0 → fn true extKind = false) ∧
    (isLocked = false → extKind = 1 → fn false 1 = true) ∧
    (2 ≤ extKind → fn isLocked extKind = false)

/-- Aggregate Tier-1 conjunction across all 12 `openssh/openssh-portable` CVEs (`H01..H12`). -/
def AllTwelveOpenSSHInvariantsHold
    (f01 : Nat → Bool → Bool → Bool → Bool) (f02 : Bool → Bool → Bool)
    (f03 : Nat → Bool → Bool → Bool) (f04 : Nat → Nat → Bool → Bool → Bool)
    (f05 : Bool → Bool → Bool) (f06 : Bool → Bool → Bool → Bool)
    (f07 : Bool → Bool → Bool → Bool) (f08 : Int → Bool)
    (f09 : List Nat → Bool) (f10 : List Nat → Bool)
    (f11 : Bool → Bool → Nat → Nat → Nat → Nat → Bool → Bool)
    (f12 : Bool → Nat → Bool) : Prop :=
  PasswdHashFloorSafe f01 ∧ AuthOptRestrictMergeSafe f02 ∧ ServconfNoneClearSafe f03 ∧
  ServerTunRestrictSafe f04 ∧ PreauthPingDropSafe f05 ∧ StrictKexGuardSafe f06 ∧
  DisableForwardingSafe f07 ∧ HostKeyVerifyRcSafe f08 ∧ UrlDecodeNoNulSafe f09 ∧
  ValidRuserSafe f10 ∧ CertPrincipalsFailClosedSafe f11 ∧ LockedAgentExtSafe f12

end OpenSSHCodeCert.Spec
