/-
  OpenSSHCodeCert.BugInjection.Historical.H05.Witness — Reverted H05 (CVE-2025-26466)
  Models `packet.c` `ssh_packet_read_poll_seqnr` replying to `SSH2_MSG_PING` before authentication.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import OpenSSHCodeCert.Spec.Slot2Transport

namespace OpenSSHCodeCert.BugInjection.Historical.H05

open OpenSSHCodeCert.Spec.Slot2Transport

/-- Reverted `packet.c` model: omits `!ssh->state->after_authentication` PING suppression. -/
def buggyPreauthPingReply (_afterAuth isRekeying : Bool) : Bool :=
  !isRekeying

theorem buggy_replies_preauth_ping :
    buggyPreauthPingReply false false = true := rfl

theorem clean_drops_preauth_ping :
    preauthPingReplyAllowed false false = false := rfl

end OpenSSHCodeCert.BugInjection.Historical.H05
