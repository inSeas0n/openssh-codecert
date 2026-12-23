/-
  VerifyAxioms — Exhaustive Pure-Init Axiom Audit Across All 136 Project-Owned Public Theorems
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorryAx, 0 native_decide, 0 Classical.choice, 0 Quot.sound).
  Every theorem depends strictly on `<= {propext}` (132 zero-axiom `[]`, 4 `[propext]`).
-/
import OpenSSHCodeCert

/-! ### Proofs.Slot1Auth (9 theorems: 9 `[]`, 0 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_nonempty_window' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.passwdHashFloor_nonempty_window

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.authOptRestrictMerge_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.authOptRestrictMerge_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_epoch_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_epoch_mono

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_restricted_irreversible' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.authOptMerge_restricted_irreversible

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.servconfNoneClear_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.servconfNoneClear_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.serverTun_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.serverTun_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.slot1_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.slot1_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot1Auth.slot1GoldenVectors_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot1Auth.slot1GoldenVectors_length

/-! ### Proofs.Slot2Transport (9 theorems: 7 `[]`, 2 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.preauthPingDrop_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.preauthPingDrop_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKexGuard_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKexGuard_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKex_initial_no_extraneous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKex_initial_no_extraneous

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.strictKexSeqStep_no_wrap' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.strictKexSeqStep_no_wrap

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.sshPacketFrameFits_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.sshPacketFrameFits_sound

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.disableForwarding_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.disableForwarding_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.hostKeyVerifyRc_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.hostKeyVerifyRc_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.slot2_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.slot2_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot2Transport.slot2GoldenVectors_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot2Transport.slot2GoldenVectors_length

/-! ### Proofs.Slot3Crypto (8 theorems: 6 `[]`, 2 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.urlDecodeNoNul_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.urlDecodeNoNul_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.validRuser_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.validRuser_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipals_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipals_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipalsAlloc_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certPrincipalsAlloc_sound

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.certValiditySpan_no_wrap' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.certValiditySpan_no_wrap

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.lockedAgentExt_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.lockedAgentExt_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.slot3_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.slot3_all_safe

/-- info: 'OpenSSHCodeCert.Proofs.Slot3Crypto.slot3GoldenVectors_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Slot3Crypto.slot3GoldenVectors_length

/-! ### Proofs.Compositional (8 theorems: 8 `[]`, 0 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.allTwelveOpenSSHInvariants_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.allTwelveOpenSSHInvariants_sound

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.sshProtocolHardening_reachable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.sshProtocolHardening_reachable

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_length

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_accept_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_accept_count

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_reject_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.allGoldenVectors_reject_count

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_ok' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_ok

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.twelveCveBoundaryChecks_all_pass

/-- info: 'OpenSSHCodeCert.Proofs.Compositional.twelveCveIds_distinct' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.Proofs.Compositional.twelveCveIds_distinct

/-! ### BugInjection.All (1 theorems: 1 `[]`, 0 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.BugInjection.allTwelveHistoricalBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.allTwelveHistoricalBugsDisproved

/-! ### BugInjection.Historical.H01..H12 (101 theorems: 101 `[]`, 0 `[propext]`) -/

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.clean_accepts_both_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.clean_accepts_both_empty

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.clean_accepts_floor_4' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.clean_accepts_floor_4

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_short_hash_1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_short_hash_1

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_hash_mismatch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_hash_mismatch

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.witness_len_lt_floor' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.witness_len_lt_floor

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.buggy_accepts_locked_hash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.buggy_accepts_locked_hash

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_locked_hash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H01.clean_rejects_locked_hash

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_primary_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_primary_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_additional_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_additional_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_both_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_accepts_both_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_rejects_neither_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_rejects_neither_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.buggy_drops_primary_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.buggy_drops_primary_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_keeps_primary_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_keeps_primary_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.buggy_drops_additional_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.buggy_drops_additional_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H02.clean_keeps_additional_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H02.clean_keeps_additional_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_principals_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_principals_none

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_ca_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_ca_none

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_banner_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_banner_none

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.clean_keeps_concrete_path' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.clean_keeps_concrete_path

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.witness_field_valid' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.witness_field_valid

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.buggy_retains_none_literal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.buggy_retains_none_literal

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_none_literal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H03.clean_clears_none_literal

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.clean_accepts_ptp_unrestricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.clean_accepts_ptp_unrestricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.clean_accepts_eth_yes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.clean_accepts_eth_yes

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_restricted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_restricted

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_disable_fwd' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_disable_fwd

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.buggy_accepts_restricted_tun' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.buggy_accepts_restricted_tun

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_restricted_tun' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H04.clean_rejects_restricted_tun

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.clean_accepts_postauth_ping' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.clean_accepts_postauth_ping

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.clean_rejects_preauth_ping' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.clean_rejects_preauth_ping

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.clean_rejects_rekeying_ping' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.clean_rejects_rekeying_ping

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.buggy_replies_preauth_ping' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.buggy_replies_preauth_ping

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H05.clean_drops_preauth_ping' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H05.clean_drops_preauth_ping

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.clean_accepts_kexinit' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.clean_accepts_kexinit

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.clean_accepts_post_kex_ignore' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.clean_accepts_post_kex_ignore

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.clean_rejects_terrapin_ignore' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.clean_rejects_terrapin_ignore

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.buggy_accepts_initial_strict_ignore' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.buggy_accepts_initial_strict_ignore

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H06.clean_rejects_initial_strict_ignore' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H06.clean_rejects_initial_strict_ignore

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.clean_accepts_allowed_forwarding' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.clean_accepts_allowed_forwarding

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.clean_rejects_disable_forwarding' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.clean_rejects_disable_forwarding

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.clean_rejects_key_denied' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.clean_rejects_key_denied

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.buggy_ignores_disable_forwarding' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.buggy_ignores_disable_forwarding

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H07.clean_enforces_disable_forwarding' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H07.clean_enforces_disable_forwarding

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.clean_accepts_zero_rc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.clean_accepts_zero_rc

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_neg1_rc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_neg1_rc

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_neg2_rc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_neg2_rc

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_pos1_rc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_pos1_rc

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.witness_rc_ne_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.witness_rc_ne_zero

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.buggy_accepts_alloc_fail' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.buggy_accepts_alloc_fail

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_alloc_fail' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H08.clean_rejects_alloc_fail

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.clean_accepts_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.clean_accepts_empty

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.clean_accepts_percent_20' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.clean_accepts_percent_20

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_percent_00' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_percent_00

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_truncated_escape' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_truncated_escape

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.witness_invalid_url' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.witness_invalid_url

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.buggy_accepts_percent_nul' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.buggy_accepts_percent_nul

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_percent_nul' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H09.clean_rejects_percent_nul

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.clean_accepts_alice' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.clean_accepts_alice

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.clean_accepts_interior_hyphen' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.clean_accepts_interior_hyphen

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.clean_rejects_leading_hyphen' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.clean_rejects_leading_hyphen

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.nonvac_rejects_space_hyphen' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.nonvac_rejects_space_hyphen

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.witness_invalid_ruser' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.witness_invalid_ruser

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.buggy_accepts_space_hyphen' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.buggy_accepts_space_hyphen

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H10.clean_rejects_space_hyphen' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H10.clean_rejects_space_hyphen

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.clean_accepts_valid_user_cert' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.clean_accepts_valid_user_cert

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.clean_accepts_valid_host_cert' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.clean_accepts_valid_host_cert

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.nonvac_rejects_empty_principals' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.nonvac_rejects_empty_principals

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.clean_rejects_expired_cert' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.clean_rejects_expired_cert

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.buggy_accepts_empty_principals' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.buggy_accepts_empty_principals

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H11.clean_rejects_empty_principals' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H11.clean_rejects_empty_principals

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.buggy_not_safe

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.clean_accepts_locked_session_bind' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.clean_accepts_locked_session_bind

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.clean_accepts_unlocked_query' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.clean_accepts_unlocked_query

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.nonvac_rejects_locked_query' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.nonvac_rejects_locked_query

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.clean_rejects_unknown_ext' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.clean_rejects_unknown_ext

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.spec_satisfiable

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.witness_query_ne_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.witness_query_ne_zero

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.buggy_accepts_locked_query' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.buggy_accepts_locked_query

/-- info: 'OpenSSHCodeCert.BugInjection.Historical.H12.clean_rejects_locked_query' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms OpenSSHCodeCert.BugInjection.Historical.H12.clean_rejects_locked_query
