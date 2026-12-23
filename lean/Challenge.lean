/-
  Challenge — Palomar Mirror of Headline Slot Theorems, Compositional Safety & 12 CVE Disproofs
  Contains 35 anonymous `example` mirrors and 38 `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (34 zero-axiom `[]`, 4 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import OpenSSHCodeCert

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot3Crypto
open OpenSSHCodeCert.Proofs.Compositional
open OpenSSHCodeCert.BugInjection

/-! ### Part 1: 12 Patched `V_10_6_P2` CVE Headline Soundness Mirrors -/

example : PasswdHashFloorSafe passwdHashFloorCheck := passwdHashFloor_safe
example : AuthOptRestrictMergeSafe authOptRestrictMerge := authOptRestrictMerge_safe
example : ServconfNoneClearSafe servconfNoneClearCheck := servconfNoneClear_safe
example : ServerTunRestrictSafe serverTunCheck := serverTun_safe
example : PreauthPingDropSafe preauthPingReplyAllowed := preauthPingDrop_safe
example : StrictKexGuardSafe strictKexPacketAllow := strictKexGuard_safe
example : DisableForwardingSafe disableForwardingCheck := disableForwarding_safe
example : HostKeyVerifyRcSafe hostKeyVerifyRcAccept := hostKeyVerifyRc_safe
example : UrlDecodeNoNulSafe urlDecodeCheck := urlDecodeNoNul_safe
example : ValidRuserSafe validRuserCheck := validRuser_safe
example : CertPrincipalsFailClosedSafe certPrincipalsCheck := certPrincipals_safe
example : LockedAgentExtSafe lockedAgentExtCheck := lockedAgentExt_safe

/-! ### Part 2: ConstellationCore Integration (5 Pillars) & Compositional Mirrors -/

example (hashLen : Nat) (cryptOk hashEq : Bool)
    (h : passwdHashFloorCheck hashLen false cryptOk hashEq = true) :
    noOverflowWindow 0 minPasswordHashLen hashLen :=
  passwdHashFloor_nonempty_window hashLen cryptOk hashEq h

example (initRestr : Bool) {s0 s : AuthOptState}
    (hr : ReachableFrom (authOptMergeSys initRestr) s0 s) (h0 : s0.restricted = true) :
    s.restricted = true :=
  authOptMerge_restricted_irreversible initRestr hr h0

example : ∀ s, Reachable (strictKexSys true) s →
    s.strictKex = true ∧ s.extraneousInInitial = false :=
  strictKex_initial_no_extraneous

example (seqNr : UInt32) (h : strictKexSeqStepOk seqNr = true) :
    (seqNr + 1).toNat = seqNr.toNat + 1 :=
  strictKexSeqStep_no_wrap seqNr h

example (payloadLen blockSize : Nat) (h : sshPacketFrameFits payloadLen blockSize = true) :
    (0 < blockSize ∧ ∃ k, blockSize = 2 ^ k) ∧
    payloadLen ≤ sshPacketAlignedLen payloadLen blockSize ∧
    sshPacketAlignedLen payloadLen blockSize % blockSize = 0 ∧
    sshPacketAlignedLen payloadLen blockSize ≤ sshPacketMaxSize :=
  sshPacketFrameFits_sound payloadLen blockSize h

example (nPrincipals : Nat) (hcur : nPrincipals ≤ certMaxPrincipalsBytes)
    (h : certPrincipalsAllocOk nPrincipals = true) :
    nPrincipals * 8 ≤ certMaxPrincipalsBytes :=
  certPrincipalsAlloc_sound nPrincipals hcur h

example (validAfter ttl : UInt64) (h : certValiditySpanNoOverflow validAfter ttl = true) :
    (validAfter + ttl).toNat = validAfter.toNat + ttl.toNat :=
  certValiditySpan_no_wrap validAfter ttl h

example : ∀ entry, entry ∈ twelveCveBoundaryChecks → entry.2 = true :=
  twelveCveBoundaryChecks_all_pass

example (initRestr : Bool)
    {a0 a : AuthOptState} (ha : ReachableFrom (authOptMergeSys initRestr) a0 a)
    (hRestr0 : a0.restricted = true)
    (k : StrictKexState) (hk : Reachable (strictKexSys true) k) :
    a.restricted = true ∧ k.strictKex = true ∧ k.extraneousInInitial = false :=
  sshProtocolHardening_reachable initRestr ha hRestr0 k hk

example :
    AllTwelveOpenSSHInvariantsHold
      passwdHashFloorCheck authOptRestrictMerge servconfNoneClearCheck serverTunCheck
      preauthPingReplyAllowed strictKexPacketAllow disableForwardingCheck hostKeyVerifyRcAccept
      urlDecodeCheck validRuserCheck certPrincipalsCheck lockedAgentExtCheck :=
  allTwelveOpenSSHInvariants_sound

example :
    ¬ PasswdHashFloorSafe Historical.H01.buggyPasswdHashFloor ∧
    ¬ AuthOptRestrictMergeSafe Historical.H02.buggyAuthOptRestrictMerge ∧
    ¬ ServconfNoneClearSafe Historical.H03.buggyServconfNoneClear ∧
    ¬ ServerTunRestrictSafe Historical.H04.buggyServerTun ∧
    ¬ PreauthPingDropSafe Historical.H05.buggyPreauthPingReply ∧
    ¬ StrictKexGuardSafe Historical.H06.buggyStrictKexPacketAllow ∧
    ¬ DisableForwardingSafe Historical.H07.buggyDisableForwarding ∧
    ¬ HostKeyVerifyRcSafe Historical.H08.buggyHostKeyVerifyRc ∧
    ¬ UrlDecodeNoNulSafe Historical.H09.buggyUrlDecode ∧
    ¬ ValidRuserSafe Historical.H10.buggyValidRuser ∧
    ¬ CertPrincipalsFailClosedSafe Historical.H11.buggyCertPrincipalsCheck ∧
    ¬ LockedAgentExtSafe Historical.H12.buggyLockedAgentExt :=
  allTwelveHistoricalBugsDisproved

/-! ### Part 3: 12 Historical CVE Disproof Mirrors (Non-Vacuity) -/

example : ¬ PasswdHashFloorSafe Historical.H01.buggyPasswdHashFloor := Historical.H01.buggy_not_safe
example : ¬ AuthOptRestrictMergeSafe Historical.H02.buggyAuthOptRestrictMerge := Historical.H02.buggy_not_safe
example : ¬ ServconfNoneClearSafe Historical.H03.buggyServconfNoneClear := Historical.H03.buggy_not_safe
example : ¬ ServerTunRestrictSafe Historical.H04.buggyServerTun := Historical.H04.buggy_not_safe
example : ¬ PreauthPingDropSafe Historical.H05.buggyPreauthPingReply := Historical.H05.buggy_not_safe
example : ¬ StrictKexGuardSafe Historical.H06.buggyStrictKexPacketAllow := Historical.H06.buggy_not_safe
example : ¬ DisableForwardingSafe Historical.H07.buggyDisableForwarding := Historical.H07.buggy_not_safe
example : ¬ HostKeyVerifyRcSafe Historical.H08.buggyHostKeyVerifyRc := Historical.H08.buggy_not_safe
example : ¬ UrlDecodeNoNulSafe Historical.H09.buggyUrlDecode := Historical.H09.buggy_not_safe
example : ¬ ValidRuserSafe Historical.H10.buggyValidRuser := Historical.H10.buggy_not_safe
example : ¬ CertPrincipalsFailClosedSafe Historical.H11.buggyCertPrincipalsCheck := Historical.H11.buggy_not_safe
example : ¬ LockedAgentExtSafe Historical.H12.buggyLockedAgentExt := Historical.H12.buggy_not_safe

/-! ### Part 4: Kernel Axiom Ceiling Pins (`38` pins, strictly `<= {propext}`) -/

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.slot1_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.slot1_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.slot2_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.slot2_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.slot3_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.slot3_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.allTwelveOpenSSHInvariants_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.allTwelveOpenSSHInvariants_sound

/-- info: 'OpenSSHCodeCert.BugInjection.allTwelveHistoricalBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.allTwelveHistoricalBugsDisproved

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_nonempty_window' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_nonempty_window

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_restricted_irreversible' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_restricted_irreversible

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKex_initial_no_extraneous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKex_initial_no_extraneous

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKexSeqStep_no_wrap' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKexSeqStep_no_wrap

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.sshPacketFrameFits_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.sshPacketFrameFits_sound

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipalsAlloc_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipalsAlloc_sound

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certValiditySpan_no_wrap' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certValiditySpan_no_wrap

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.sshProtocolHardening_reachable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.sshProtocolHardening_reachable

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.authOptRestrictMerge_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.authOptRestrictMerge_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.servconfNoneClear_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.servconfNoneClear_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.serverTun_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.serverTun_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.preauthPingDrop_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.preauthPingDrop_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKexGuard_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKexGuard_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.disableForwarding_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.disableForwarding_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.hostKeyVerifyRc_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.hostKeyVerifyRc_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.urlDecodeNoNul_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.urlDecodeNoNul_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.validRuser_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.validRuser_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipals_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipals_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.lockedAgentExt_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.lockedAgentExt_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.buggy_not_safe
