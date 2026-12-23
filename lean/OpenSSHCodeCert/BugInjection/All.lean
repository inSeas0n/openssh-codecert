/-
  OpenSSHCodeCert.BugInjection.All — Aggregate Re-Export & 12/12 Historical CVE Disproof Bundle
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, 0 axioms).
-/
import OpenSSHCodeCert.BugInjection.Historical.H01.Witness
import OpenSSHCodeCert.BugInjection.Historical.H01.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H01.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H02.Witness
import OpenSSHCodeCert.BugInjection.Historical.H02.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H02.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H03.Witness
import OpenSSHCodeCert.BugInjection.Historical.H03.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H03.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H04.Witness
import OpenSSHCodeCert.BugInjection.Historical.H04.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H04.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H05.Witness
import OpenSSHCodeCert.BugInjection.Historical.H05.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H05.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H06.Witness
import OpenSSHCodeCert.BugInjection.Historical.H06.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H06.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H07.Witness
import OpenSSHCodeCert.BugInjection.Historical.H07.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H07.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H08.Witness
import OpenSSHCodeCert.BugInjection.Historical.H08.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H08.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H09.Witness
import OpenSSHCodeCert.BugInjection.Historical.H09.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H09.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H10.Witness
import OpenSSHCodeCert.BugInjection.Historical.H10.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H10.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H11.Witness
import OpenSSHCodeCert.BugInjection.Historical.H11.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H11.Disproof
import OpenSSHCodeCert.BugInjection.Historical.H12.Witness
import OpenSSHCodeCert.BugInjection.Historical.H12.NonVacuity
import OpenSSHCodeCert.BugInjection.Historical.H12.Disproof

namespace OpenSSHCodeCert.BugInjection

open OpenSSHCodeCert.Spec

/-- Non-vacuity certificate: every one of the 12 historical OpenSSH CVE buggy models (`H01..H12`)
    is strictly disproved against its corresponding Tier-1 specification predicate. -/
theorem allTwelveHistoricalBugsDisproved :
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
  ⟨Historical.H01.buggy_not_safe,
   Historical.H02.buggy_not_safe,
   Historical.H03.buggy_not_safe,
   Historical.H04.buggy_not_safe,
   Historical.H05.buggy_not_safe,
   Historical.H06.buggy_not_safe,
   Historical.H07.buggy_not_safe,
   Historical.H08.buggy_not_safe,
   Historical.H09.buggy_not_safe,
   Historical.H10.buggy_not_safe,
   Historical.H11.buggy_not_safe,
   Historical.H12.buggy_not_safe⟩

end OpenSSHCodeCert.BugInjection
