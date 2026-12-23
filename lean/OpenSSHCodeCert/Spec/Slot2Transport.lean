/-
  OpenSSHCodeCert.Spec.Slot2Transport — Tier-2 Executable Models & Golden Vectors (H05–H08)
  Target: openssh/openssh-portable tag `V_10_6_P2` (`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Consumes `ConstellationCore.Protocol`, `ConstellationCore.CryptoPrim`, and `ConstellationCore.MemLayout`.

  GoldenVector Field Mapping (`slot = "slot2_transport"`):
  - H05 (`CVE-2025-26466`, `packet.c` `ssh_packet_read_poll_seqnr` PING):
      `p_bool1` = `afterAuth` (`ssh->state->after_authentication`)
      `p_bool2` = `isRekeying` (`ssh_packet_is_rekeying(ssh)`)
      `p_int1`  = PING payload byte length (`0`, `16`, `64`, `256`, `1024`)
      `expected_accept` = `preauthPingReplyAllowed afterAuth isRekeying` (`true` iff PONG queued)
  - H06 (`CVE-2023-48795`, `kex.c`/`packet.c` Terrapin strict KEX):
      `p_bool1` = `isInitialKex` (`(ssh->kex->flags & KEX_INITIAL) != 0`)
      `p_bool2` = `strictKex` (`ssh->kex->kex_strict != 0`)
      `p_bool3` = `isExtraneous` (message is `IGNORE`(2), `UNIMPLEMENTED`(3), `DEBUG`(4), or `PING`(192))
      `p_int1`  = SSH2 message type code (`2`, `3`, `4`, `192`, `20`, `21`)
      `expected_accept` = `strictKexPacketAllow isInitialKex strictKex isExtraneous`
  - H07 (`CVE-2025-32728`, `session.c` `session_auth_agent_req` / `session_setup_x11fwd`):
      `p_bool1` = `keyPermits` (`auth_opts->permit_agent_forwarding_flag` or `permit_x11_forwarding_flag`)
      `p_bool2` = `srvAllows` (`options.allow_agent_forwarding` or `options.x11_forwarding`)
      `p_bool3` = `disableFwd` (`options.disable_forwarding`)
      `p_int1`  = forwarding kind (`0` = agent forwarding, `1` = X11 forwarding)
      `p_int2`  = session channel sequence index (`1`, `2`)
      `expected_accept` = `disableForwardingCheck keyPermits srvAllows disableFwd`
  - H08 (`CVE-2025-26465`, `sshconnect2.c` `verify_host_key_callback`):
      `p_int1`  = `rc` (return code of `verify_host_key()`, `0` = OK, `-2` = `SSH_ERR_ALLOC_FAIL`, `-1` = mismatch)
      `p_bool1` = `verifyHostKeyDns` context flag
      `p_str1`  = symbolic status label
      `expected_accept` = `hostKeyVerifyRcAccept rc`
-/
import Vendor.ConstellationCoreSingle
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.VectorSchema

namespace OpenSSHCodeCert.Spec.Slot2Transport

open OpenSSHCodeCert.Spec

/-- `PACKET_MAX_SIZE` (`256 * 1024`) from `packet.c`. -/
def sshPacketMaxSize : Nat := 262144

/-- H05 (`CVE-2025-26466`, `packet.c`):
    Models `ssh_packet_read_poll_seqnr` `SSH2_MSG_PING` handler: replies with `SSH2_MSG_PONG`
    only after authentication completes and outside active key exchange/rekeying. -/
def preauthPingReplyAllowed (afterAuth isRekeying : Bool) : Bool :=
  afterAuth && !isRekeying

/-- H06 (`CVE-2023-48795`, `kex.c`, `packet.c`):
    Models Terrapin strict KEX guard rejecting extraneous transport messages
    (`IGNORE`/`DEBUG`/`UNIMPLEMENTED`/`PING`) during initial KEX. -/
def strictKexPacketAllow (isInitialKex strictKex isExtraneous : Bool) : Bool :=
  !(isInitialKex && strictKex && isExtraneous)

/-- Checked 32-bit SSH packet sequence-number increment guard reusing `ConstellationCore.CryptoPrim`. -/
def strictKexSeqStepOk (seqNr : UInt32) : Bool :=
  ConstellationCore.CryptoPrim.addNoOverflowU32 seqNr 1

/-- SSH RFC 4253 / `packet.c` cipher-block aligned packet length via `ConstellationCore.MemLayout.alignPad`. -/
def sshPacketAlignedLen (payloadLen blockSize : Nat) : Nat :=
  ConstellationCore.MemLayout.alignPad payloadLen blockSize

/-- Checked SSH binary-packet alignment & `PACKET_MAX_SIZE` bound via `ConstellationCore.MemLayout.alignPadFits`. -/
def sshPacketFrameFits (payloadLen blockSize : Nat) : Bool :=
  ConstellationCore.MemLayout.alignPadFits payloadLen blockSize sshPacketMaxSize

/-- Transport-layer strict-KEX state machine for `ConstellationCore.Protocol.TransSys`. -/
structure StrictKexState where
  inInitialKex : Bool
  strictKex : Bool
  extraneousInInitial : Bool
  seqNr : UInt32
  deriving DecidableEq, Repr

/-- Transition system modeling initial KEX packet dispatch under Terrapin strict KEX:
    every received packet is gated by `strictKexPacketAllow` and checked 32-bit sequence-number
    non-overflow (`strictKexSeqStepOk`); `SSH2_MSG_NEWKEYS` clears `inInitialKex` and resets `seqNr`. -/
def strictKexSys (strictKex : Bool) : ConstellationCore.Protocol.TransSys StrictKexState where
  init s :=
    s = { inInitialKex := true, strictKex := strictKex, extraneousInInitial := false, seqNr := 0 }
  step s s' :=
    (∃ isExtraneous : Bool,
      strictKexPacketAllow s.inInitialKex s.strictKex isExtraneous = true ∧
      strictKexSeqStepOk s.seqNr = true ∧
      s' = { inInitialKex := s.inInitialKex,
             strictKex := s.strictKex,
             extraneousInInitial := s.extraneousInInitial || (s.inInitialKex && isExtraneous),
             seqNr := s.seqNr + 1 }) ∨
    (s.inInitialKex = true ∧
      s' = { inInitialKex := false,
             strictKex := s.strictKex,
             extraneousInInitial := s.extraneousInInitial,
             seqNr := 0 })

/-- H07 (`CVE-2025-32728`, `session.c`):
    Models `session_auth_agent_req` and `session_setup_x11fwd` enforcing `options.disable_forwarding`. -/
def disableForwardingCheck (keyPermits srvAllows disableFwd : Bool) : Bool :=
  keyPermits && srvAllows && !disableFwd

/-- H08 (`CVE-2025-26465`, `sshconnect2.c`):
    Models `verify_host_key_callback`: accepts iff `verify_host_key()` returned exactly `0`,
    rejecting all non-zero error codes (including `-2` `SSH_ERR_ALLOC_FAIL`). -/
def hostKeyVerifyRcAccept : Int → Bool
  | Int.ofNat 0 => true
  | Int.ofNat (Nat.succ _) => false
  | Int.negSucc _ => false

/-! ### Balanced Slot 2 Golden Vectors (`slot2_transport`, 32 vectors: 16 accept, 16 reject) -/

private def mkH05 (id desc : String) (afterAuth isRekeying : Bool) (payloadLen : Int) : GoldenVector :=
  { id := id
    caseId := "H05"
    advisoryId := "CVE-2025-26466"
    slot := "slot2_transport"
    description := desc
    expectedAccept := preauthPingReplyAllowed afterAuth isRekeying
    pInt1 := payloadLen
    pBool1 := afterAuth
    pBool2 := isRekeying }

private def mkH06 (id desc : String)
    (isInitialKex strictKex isExtraneous : Bool) (msgType : Int) : GoldenVector :=
  { id := id
    caseId := "H06"
    advisoryId := "CVE-2023-48795"
    slot := "slot2_transport"
    description := desc
    expectedAccept := strictKexPacketAllow isInitialKex strictKex isExtraneous
    pInt1 := msgType
    pBool1 := isInitialKex
    pBool2 := strictKex
    pBool3 := isExtraneous }

private def mkH07 (id desc : String)
    (keyPermits srvAllows disableFwd : Bool) (fwdKind sessionIdx : Int) : GoldenVector :=
  { id := id
    caseId := "H07"
    advisoryId := "CVE-2025-32728"
    slot := "slot2_transport"
    description := desc
    expectedAccept := disableForwardingCheck keyPermits srvAllows disableFwd
    pInt1 := fwdKind
    pInt2 := sessionIdx
    pBool1 := keyPermits
    pBool2 := srvAllows
    pBool3 := disableFwd }

private def mkH08 (id desc : String) (rc : Int) (verifyDns : Bool) (label : String) : GoldenVector :=
  { id := id
    caseId := "H08"
    advisoryId := "CVE-2025-26465"
    slot := "slot2_transport"
    description := desc
    expectedAccept := hostKeyVerifyRcAccept rc
    pInt1 := rc
    pBool1 := verifyDns
    pStr1 := label }

/-- 32 balanced Slot 2 golden vectors (H05: 8, H06: 8, H07: 8, H08: 8). -/
def slot2GoldenVectors : List GoldenVector := [
  -- H05: packet.c SSH2_MSG_PING preauth drop (8 vectors: 4 accept, 4 reject)
  mkH05 "H05-01" "postauth_idle_empty_ping_pong_accept" true false 0,
  mkH05 "H05-02" "postauth_idle_16b_ping_pong_accept" true false 16,
  mkH05 "H05-03" "postauth_idle_256b_ping_pong_accept" true false 256,
  mkH05 "H05-04" "postauth_idle_1024b_ping_pong_accept" true false 1024,
  mkH05 "H05-05" "cve_witness_preauth_16b_ping_drop" false false 16,
  mkH05 "H05-06" "preauth_1024b_ping_flood_drop" false false 1024,
  mkH05 "H05-07" "postauth_rekeying_16b_ping_drop" true true 16,
  mkH05 "H05-08" "preauth_initial_kex_64b_ping_drop" false true 64,

  -- H06: kex.c/packet.c Terrapin strict KEX (8 vectors: 4 accept, 4 reject)
  mkH06 "H06-01" "cve_witness_initial_strict_ignore_reject" true true true 2,
  mkH06 "H06-02" "initial_strict_debug_reject" true true true 4,
  mkH06 "H06-03" "initial_strict_unimplemented_reject" true true true 3,
  mkH06 "H06-04" "initial_strict_ping_reject" true true true 192,
  mkH06 "H06-05" "initial_strict_kexinit_accept" true true false 20,
  mkH06 "H06-06" "initial_strict_newkeys_accept" true true false 21,
  mkH06 "H06-07" "post_initial_strict_ignore_accept" false true true 2,
  mkH06 "H06-08" "initial_nonstrict_ignore_accept" true false true 2,

  -- H07: session.c disable_forwarding override (8 vectors: 4 accept, 4 reject)
  mkH07 "H07-01" "agent_fwd_permitted_accept" true true false 0 1,
  mkH07 "H07-02" "x11_fwd_permitted_accept" true true false 1 1,
  mkH07 "H07-03" "agent_fwd_session2_permitted_accept" true true false 0 2,
  mkH07 "H07-04" "x11_fwd_session2_permitted_accept" true true false 1 2,
  mkH07 "H07-05" "cve_witness_agent_disable_forwarding_reject" true true true 0 1,
  mkH07 "H07-06" "cve_witness_x11_disable_forwarding_reject" true true true 1 1,
  mkH07 "H07-07" "agent_key_disallows_reject" false true false 0 1,
  mkH07 "H07-08" "x11_server_disallows_reject" true false false 1 1,

  -- H08: sshconnect2.c verify_host_key_callback (8 vectors: 4 accept, 4 reject)
  mkH08 "H08-01" "known_hosts_rc_0_accept" 0 false "known_host_ok",
  mkH08 "H08-02" "dnssec_sshfp_rc_0_accept" 0 true "dnssec_sshfp_ok",
  mkH08 "H08-03" "cert_authority_rc_0_accept" 0 false "cert_authority_ok",
  mkH08 "H08-04" "dns_verified_rc_0_accept" 0 true "dns_verified_ok",
  mkH08 "H08-05" "cve_witness_alloc_fail_rc_neg2_reject" (-2) true "SSH_ERR_ALLOC_FAIL",
  mkH08 "H08-06" "hostkey_mismatch_rc_neg1_reject" (-1) false "HOSTKEY_MISMATCH",
  mkH08 "H08-07" "invalid_format_rc_neg4_reject" (-4) true "SSH_ERR_INVALID_FORMAT",
  mkH08 "H08-08" "positive_nonzero_rc_1_reject" 1 false "POSITIVE_NONZERO_RC"
]

end OpenSSHCodeCert.Spec.Slot2Transport
