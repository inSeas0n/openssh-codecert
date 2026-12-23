/-
  OpenSSHCodeCert.Proofs.Slot2Transport — Constructive Tier-1 Security Proofs for H05–H08
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.Protocol`, `ConstellationCore.CryptoPrim`, and `ConstellationCore.MemLayout`.
-/
import OpenSSHCodeCert.Spec.SecuritySpec
import OpenSSHCodeCert.Spec.Slot2Transport

namespace OpenSSHCodeCert.Proofs.Slot2Transport

open ConstellationCore.Protocol
open ConstellationCore.CryptoPrim
open ConstellationCore.MemLayout
open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Spec.Slot2Transport

/-- H05 (`CVE-2025-26466`): `preauthPingReplyAllowed` satisfies `PreauthPingDropSafe`. -/
theorem preauthPingDrop_safe : PreauthPingDropSafe preauthPingReplyAllowed := by
  intro afterAuth isRekeying
  refine ⟨?_, ?_⟩
  · intro hDrop
    rcases hDrop with hPre | hRekey
    · subst hPre; rfl
    · subst hRekey; cases afterAuth <;> rfl
  · intro _ _
    rfl

/-- H06 (`CVE-2023-48795`): `strictKexPacketAllow` satisfies `StrictKexGuardSafe`. -/
theorem strictKexGuard_safe : StrictKexGuardSafe strictKexPacketAllow := by
  intro isInitialKex strictKex isExtraneous
  refine ⟨?_, ?_⟩
  · intro _
    rfl
  · intro hOk
    rcases hOk with hNotInit | hNotStrict | hNotExt
    · subst hNotInit; rfl
    · subst hNotStrict; cases isInitialKex <;> rfl
    · subst hNotExt; cases isInitialKex <;> cases strictKex <;> rfl

/-- H06 Protocol bridge via `ConstellationCore.Protocol.inv_holds_all_reachable`:
    in every reachable state of `strictKexSys true`, `strictKex` remains enabled and
    no extraneous message (`IGNORE`/`DEBUG`/`UNIMPLEMENTED`/`PING`) is ever accepted
    during initial KEX. -/
theorem strictKex_initial_no_extraneous :
    ∀ s, Reachable (strictKexSys true) s →
      s.strictKex = true ∧ s.extraneousInInitial = false := by
  apply inv_holds_all_reachable (strictKexSys true)
    (fun s => s.strictKex = true ∧ s.extraneousInInitial = false)
  refine ⟨?_, ?_⟩
  · intro s hs
    subst hs
    exact ⟨rfl, rfl⟩
  · intro s s' hinv hstep
    rcases hstep with ⟨isExtraneous, hAllow, _, heq⟩ | ⟨_, heq⟩
    · subst heq
      refine ⟨hinv.1, ?_⟩
      cases hInit : s.inInitialKex with
      | false =>
        show (s.extraneousInInitial || (false && isExtraneous)) = false
        rw [hinv.2]
        rfl
      | true =>
        cases hExt : isExtraneous with
        | false =>
          show (s.extraneousInInitial || (true && false)) = false
          rw [hinv.2]
          rfl
        | true =>
          rw [hInit, hinv.1, hExt] at hAllow
          exact Bool.noConfusion hAllow
    · subst heq
      exact hinv

/-- H06 CryptoPrim bridge via `ConstellationCore.CryptoPrim.addNoOverflowU32_sound`:
    any checked packet-sequence increment under `strictKexSeqStepOk` never wraps modulo `2^32`. -/
theorem strictKexSeqStep_no_wrap (seqNr : UInt32) (h : strictKexSeqStepOk seqNr = true) :
    (seqNr + 1).toNat = seqNr.toNat + 1 :=
  addNoOverflowU32_sound seqNr 1 h

/-- Transport framing MemLayout bridge via `ConstellationCore.MemLayout.alignPadFits_sound`
    and `alignPad_ge_and_aligned`: any cipher-block aligned SSH packet passing `sshPacketFrameFits`
    has power-of-two block size, covers `payloadLen`, is aligned modulo `blockSize`, and stays
    within `sshPacketMaxSize`. -/
theorem sshPacketFrameFits_sound (payloadLen blockSize : Nat)
    (h : sshPacketFrameFits payloadLen blockSize = true) :
    (0 < blockSize ∧ ∃ k, blockSize = 2 ^ k) ∧
    payloadLen ≤ sshPacketAlignedLen payloadLen blockSize ∧
    sshPacketAlignedLen payloadLen blockSize % blockSize = 0 ∧
    sshPacketAlignedLen payloadLen blockSize ≤ sshPacketMaxSize := by
  have hFits := alignPadFits_sound payloadLen blockSize sshPacketMaxSize h
  have hAlign := alignPad_ge_and_aligned payloadLen blockSize hFits.1.1
  exact ⟨hFits.1, hAlign.1, hAlign.2, hFits.2.2⟩

/-- H07 (`CVE-2025-32728`): `disableForwardingCheck` satisfies `DisableForwardingSafe`. -/
theorem disableForwarding_safe : DisableForwardingSafe disableForwardingCheck := by
  intro keyPermits srvAllows disableFwd
  refine ⟨?_, ?_⟩
  · intro hDeny
    rcases hDeny with hk | hs | hd
    · subst hk; rfl
    · subst hs; cases keyPermits <;> rfl
    · subst hd; cases keyPermits <;> cases srvAllows <;> rfl
  · intro _ _ _
    rfl

/-- H08 (`CVE-2025-26465`): `hostKeyVerifyRcAccept` satisfies `HostKeyVerifyRcSafe`. -/
theorem hostKeyVerifyRc_safe : HostKeyVerifyRcSafe hostKeyVerifyRcAccept := by
  intro rc
  refine ⟨?_, ?_⟩
  · intro h0
    subst h0
    rfl
  · intro hNe
    cases rc with
    | ofNat n =>
      cases n with
      | zero => exact False.elim (hNe rfl)
      | succ _ => rfl
    | negSucc _ => rfl

/-- Combined Slot 2 conjunction proving all four transport/session invariants (`H05–H08`). -/
theorem slot2_all_safe :
    PreauthPingDropSafe preauthPingReplyAllowed ∧
    StrictKexGuardSafe strictKexPacketAllow ∧
    DisableForwardingSafe disableForwardingCheck ∧
    HostKeyVerifyRcSafe hostKeyVerifyRcAccept :=
  ⟨preauthPingDrop_safe, strictKexGuard_safe, disableForwarding_safe, hostKeyVerifyRc_safe⟩

/-- Slot 2 exports 32 balanced golden vectors (`H05–H08`). -/
theorem slot2GoldenVectors_length : slot2GoldenVectors.length = 32 := rfl

end OpenSSHCodeCert.Proofs.Slot2Transport
