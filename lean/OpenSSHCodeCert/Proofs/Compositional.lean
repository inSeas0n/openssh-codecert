/-
  OpenSSHCodeCert.Proofs.Compositional — Cross-Slot Compositional Safety & CertComb Audit
  Target: openssh/openssh-portable tag `V_10_6_P2` (`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.CertComb` (`checkAll`, `checkAll_sound`, `checkAllDistinctPairs`)
  and `ConstellationCore.Protocol` (`Reachable`, `ReachableFrom`).
-/
import Vendor.ConstellationCoreSingle
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.VectorSchema
import OpenSSHCodeCert.Spec.Slot1Auth
import OpenSSHCodeCert.Spec.Slot2Transport
import OpenSSHCodeCert.Spec.Slot3Crypto
import OpenSSHCodeCert.Proofs.Slot1Auth
import OpenSSHCodeCert.Proofs.Slot2Transport
import OpenSSHCodeCert.Proofs.Slot3Crypto

namespace OpenSSHCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
open ConstellationCore.Protocol
open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot1Auth
open OpenSSHCodeCert.Spec.Slot2Transport
open OpenSSHCodeCert.Spec.Slot3Crypto
open OpenSSHCodeCert.Proofs.Slot1Auth
open OpenSSHCodeCert.Proofs.Slot2Transport
open OpenSSHCodeCert.Proofs.Slot3Crypto

/-- Master compositional theorem proving all 12 `openssh-portable` `V_10_6_P2`
    Tier-1 security invariants (`H01..H12`) hold simultaneously. -/
theorem allTwelveOpenSSHInvariants_sound :
    AllTwelveOpenSSHInvariantsHold
      passwdHashFloorCheck authOptRestrictMerge servconfNoneClearCheck serverTunCheck
      preauthPingReplyAllowed strictKexPacketAllow disableForwardingCheck hostKeyVerifyRcAccept
      urlDecodeCheck validRuserCheck certPrincipalsCheck lockedAgentExtCheck :=
  ⟨passwdHashFloor_safe, authOptRestrictMerge_safe, servconfNoneClear_safe, serverTun_safe,
   preauthPingDrop_safe, strictKexGuard_safe, disableForwarding_safe, hostKeyVerifyRc_safe,
   urlDecodeNoNul_safe, validRuser_safe, certPrincipals_safe, lockedAgentExt_safe⟩

/-- Compositional `ConstellationCore.Protocol` reachability invariant across Slot 1 (`auth-options.c`)
    and Slot 2 (`packet.c` Terrapin strict KEX): every reachable strict-KEX transport state stays
    free of extraneous initial-KEX packets AND every reachable option-merge continuation from a
    restricted auth state remains irreversibly restricted. -/
theorem sshProtocolHardening_reachable (initRestr : Bool)
    {a0 a : AuthOptState} (ha : ReachableFrom (authOptMergeSys initRestr) a0 a)
    (hRestr0 : a0.restricted = true)
    (k : StrictKexState) (hk : Reachable (strictKexSys true) k) :
    a.restricted = true ∧ k.strictKex = true ∧ k.extraneousInInitial = false :=
  ⟨authOptMerge_restricted_irreversible initRestr ha hRestr0,
   (strictKex_initial_no_extraneous k hk).1,
   (strictKex_initial_no_extraneous k hk).2⟩

/-- Aggregate golden vector list across all 3 disjoint SMAT slots (`36 + 32 + 42 = 110`). -/
def allGoldenVectors : List GoldenVector :=
  slot1GoldenVectors ++ slot2GoldenVectors ++ slot3GoldenVectors

/-- Exact total count of golden vectors across Slots 1–3 (`110 >= 72`). -/
theorem allGoldenVectors_length : allGoldenVectors.length = 110 := rfl

/-- Exact count of accept (`expectedAccept = true`) golden vectors (`56`). -/
theorem allGoldenVectors_accept_count :
    (allGoldenVectors.filter (fun v => v.expectedAccept)).length = 56 := rfl

/-- Exact count of reject (`expectedAccept = false`) golden vectors (`54`). -/
theorem allGoldenVectors_reject_count :
    (allGoldenVectors.filter (fun v => !v.expectedAccept)).length = 54 := rfl

/-- 12-entry boundary-check certificate pairing one canonical accept and one canonical reject
    evaluation from each of the 12 `V_10_6_P2` Tier-2 models (`H01..H12`). -/
def twelveCveBoundaryChecks : List (Nat × Bool) := [
  (1,  passwdHashFloorCheck 13 false true true && !passwdHashFloorCheck 1 false true true),
  (2,  authOptRestrictMerge true false && !authOptRestrictMerge false false),
  (3,  servconfNoneClearCheck 0 true false && !servconfNoneClearCheck 0 false false),
  (4,  serverTunCheck 3 1 false false && !serverTunCheck 3 1 false true),
  (5,  preauthPingReplyAllowed true false && !preauthPingReplyAllowed false false),
  (6,  strictKexPacketAllow true true false && !strictKexPacketAllow true true true),
  (7,  disableForwardingCheck true true false && !disableForwardingCheck true true true),
  (8,  hostKeyVerifyRcAccept 0 && !hostKeyVerifyRcAccept (-2)),
  (9,  urlDecodeCheck [97, 108, 105, 99, 101, 37, 50, 48, 98, 111, 98] &&
       !urlDecodeCheck [97, 108, 105, 99, 101, 37, 48, 48, 98, 111, 98]),
  (10, validRuserCheck [97, 108, 105, 99, 101] &&
       !validRuserCheck [97, 108, 105, 99, 101, 32, 45, 111]),
  (11, certPrincipalsCheck false false 1000 2000 1500 1 true &&
       !certPrincipalsCheck false false 1000 2000 1500 0 false),
  (12, lockedAgentExtCheck true 0 && !lockedAgentExtCheck true 1)
]

/-- CertComb witness check: all 12 `H01..H12` boundary certificates pass. -/
theorem twelveCveBoundaryChecks_ok :
    checkAll (fun entry => entry.2) twelveCveBoundaryChecks = true := by
  decide

/-- Soundness bridge via `ConstellationCore.CertComb.checkAll_sound`: every CVE entry in
    `twelveCveBoundaryChecks` passes both its canonical accept and reject checks. -/
theorem twelveCveBoundaryChecks_all_pass :
    ∀ entry, entry ∈ twelveCveBoundaryChecks → entry.2 = true :=
  checkAll_sound (fun entry => entry.2) twelveCveBoundaryChecks twelveCveBoundaryChecks_ok

/-- CertComb pairwise-disjointness check: all 12 CVE case indices (`1..12`) are distinct. -/
theorem twelveCveIds_distinct :
    checkAllDistinctPairs (fun a b => decide (a.1 ≠ b.1)) twelveCveBoundaryChecks = true := by
  decide

end OpenSSHCodeCert.Proofs.Compositional
