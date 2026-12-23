# OpenSSHCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `openssh/openssh-portable` (`V_10_6_P2`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))  
**Date:** `2026-12-23` · **Version:** `1.0.0` · **Target:** `openssh/openssh-portable` tag `V_10_6_P2` (`OpenSSH_10.6p2`, commit `d449e662b6b8b8cb20e852d8084c269af1c5e8f1`, released `2026-11-05`, OpenSSH `LICENCE`)  
**Audit Status:** **`PASS_EXACT_PARITY` / `PASS_ALL_BUGS_CAUGHT`** (`zero_day_embargo_triggered = false`; `110/110` live ASan+UBSan parity, `12/12` isolated TempDir CVE-reintroduction kills; see [`SECURITY.md`](../SECURITY.md))

---

## Abstract

We present **OpenSSHCodeCert**, a Pure-`Init` Lean `4.37.0` [1] real-code formal verification,
`BugInjection/` non-vacuity disproof, and live C11 AddressSanitizer [2] + UndefinedBehaviorSanitizer
differential verification campaign targeting **`openssh/openssh-portable`** pinned read-only at
official release tag **`V_10_6_P2`** (`OpenSSH_10.6p2`, commit
`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`, `17` LF-normalized SHA-256-locked runtime files in
`artifacts/upstream_pin.json`). Spanning three strictly disjoint verification slots—Authentication
& Server Configuration (`H01`–`H04`), SSH Transport, KEX & Forwarding (`H05`–`H08`), and URI,
Username, Certificate & Agent Boundaries (`H09`–`H12`)—the campaign formalizes twelve
already-patched C11 advisories atop verbatim vendored **`ConstellationCore v1.4.0`** across five
pillars (`ByteSec`, `Protocol`, `CryptoPrim`, `MemLayout`, `CertComb`; `26` canon references).

Across `51` positive Pure-`Init` Lean `4.37.0` modules under `lean/` (`50` project-owned + `1`
verbatim vendored `ConstellationCoreSingle.lean`, `161/161` Lake jobs, `0` Mathlib, `0 sorry`,
`0 native_decide`), `lean/VerifyAxioms.lean` audits **136** project-owned public theorems (**132**
zero-axiom `[]`, **4** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) alongside **193**
vendored canon theorems (**329** public theorems total). In `lean/Challenge.lean`, **35** anonymous
`example` mirrors and **38** `#guard_msgs` axiom pins (`34 []`, `4 [propext]`) replay cleanly across
**5/5** independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`,
`leanchecker-paranoid`, `nanoda_bin`), while **12/12** lowercase negative controls
(`lean/neg/neg_01.lean`..`neg_12.lean`) are refuted by the kernel (`rc = 1`). Driving unmodified
`V_10_6_P2` compiled under WSL2 `clang-18` (`-std=c11 -O1 -g -fsanitize=address,undefined`) achieves
**110/110** exact differential parity (`agreement_rate = 1.0`, `pearson_r = 1.0`, `56` accept /
`54` reject, `0` sanitizer errors), **12/12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()`
CVE-reintroduction runs (`live_repo_unchanged = true`), and an Anti-Goodhart Dual-TCB Tier-1
boundary of **1.6099%** (`104 / 6,460` project-owned code LOC `<= 5.00%`, strictly excluding
`3,353` LOC of vendored canon; `9,813` full-repo LOC, full-repo ratio `1.0598%`).

---

## 1. Motivation & Protocol Scope

OpenSSH implements the SSH-2 transport layer [3], user authentication [4], connection and
forwarding channels [5], certificate authority verification, and key-agent extensions in manual-memory
C11. Even single-line omissions in password hash length floors, `authorized_keys` option merging,
`sshd_config` `"none"` clearing, strict-KEX prefix truncation guards [6], host-key callback error
checks, URI percent-decoding, username option-injection sanitization, empty-principal certificate
checks, or locked-agent extension gates can yield authentication bypasses, MitM downgrades,
forwarding policy escapes, or command-line option injection.

Dynamic sanitizers such as AddressSanitizer [2] detect concrete memory violations on exercised
inputs, whereas interactive theorem provers such as Lean 4 [1] establish universal safety invariants
across all inputs. **OpenSSHCodeCert** combines both against pinned `V_10_6_P2` (`d449e662b6b8`)
without modifying upstream C11 source:

1. **Two-Tier Pure-`Init` Lean `4.37.0` Proof Tower:** Separates a `104`-LOC human-auditable Tier-1
   specification (`SecuritySpec.lean`, `0` imports) from `463` LOC of line-anchored Tier-2 executable
   models and `1,580` LOC of disjoint soundness proofs and `BugInjection/` non-vacuity disproofs.
2. **Executable Differential Parity (`110` Golden Vectors):** Evaluates all three disjoint slot
   models inside Lean `4.37.0` into `artifacts/golden_vectors.json` and drives unmodified
   `V_10_6_P2` static libraries (`libssh.a`) and object units compiled under WSL2 `clang-18`
   ASan+UBSan.
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12`):** Reverts each fix one surgical
   `.diff` at a time inside disposable directories, rebuilds the affected OpenSSH object units, and
   verifies every reversion fails non-zero (`rc = 42`) with its canonical `WITNESS_*` token while
   preserving `live_repo_unchanged = true`.

---

## 2. Complete `H01`–`H12` Coverage Matrix (`V_10_6_P2`)

| ID | Advisory | Slot & Standard | Upstream C11 Target (`V_10_6_P2`) | Harness Boundary | Tier-1 Predicate & Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-123158` | Slot 1 · Auth [4] | `auth-passwd.c` (`sys_auth_passwd` `MIN_PASSWORD_HASH_LEN >= 4` floor) | `linked_openssh_internal` | `PasswdHashFloorSafe` · `WITNESS_H01_PASSWD_SHORT_HASH_BYPASS` |
| `H02` | `CVE-2026-106586` | Slot 1 · Auth [4] | `auth-options.c` (`sshauthopt_merge` `OPTFLAG_OR(restricted)`) | `pure_public_api` | `AuthOptRestrictMergeSafe` · `WITNESS_H02_AUTHOPT_RESTRICT_DROP` |
| `H03` | `CVE-2026-106587` | Slot 1 · Config | `servconf.c` (`copy_set_server_options` preauth `CLEAR_ON_NONE`) | `linked_openssh_internal` | `ServconfNoneClearSafe` · `WITNESS_H03_SERVCONF_NONE_NOT_CLEARED` |
| `H04` | `CVE-2026-73283` | Slot 1 · Tunnel [5] | `serverloop.c` (`server_request_tun` `auth_opts->restricted` guard) | `sole_tu_include` | `ServerTunRestrictSafe` · `WITNESS_H04_TUN_RESTRICT_BYPASS` |
| `H05` | `CVE-2025-26466` | Slot 2 · Transport [3] | `packet.c` (`ssh_packet_read_poll_seqnr` preauth/KEX PONG drop) | `pure_public_api` | `PreauthPingDropSafe` · `WITNESS_H05_PREAUTH_PING_PONG` |
| `H06` | `CVE-2023-48795` | Slot 2 · Strict KEX [6] | `kex.c`, `packet.c` (Terrapin strict KEX extraneous message reject) | `pure_public_api` | `StrictKexGuardSafe` · `WITNESS_H06_STRICT_KEX_EXTRANEOUS` |
| `H07` | `CVE-2025-32728` | Slot 2 · Channels [5] | `session.c` (`session_auth_agent_req` & `session_setup_x11fwd` override) | `sole_tu_include` | `DisableForwardingSafe` · `WITNESS_H07_DISABLE_FORWARDING_BYPASS` |
| `H08` | `CVE-2025-26465` | Slot 2 · Hostkey [3] | `sshconnect2.c` (`verify_host_key_callback` `verify_host_key() != 0`) | `sole_tu_include` | `HostKeyVerifyRcSafe` · `WITNESS_H08_HOSTKEY_VERIFY_RC_BYPASS` |
| `H09` | `CVE-2025-61985` | Slot 3 · URI Parse | `misc.c` (`urldecode` rejects `%00` NUL and malformed `%` escapes) | `pure_public_api` | `UrlDecodeNoNulSafe` · `WITNESS_H09_URLDECODE_NUL_BYPASS` |
| `H10` | `CVE-2026-35386` | Slot 3 · CLI Parse | `readconf.c` (`ssh_valid_ruser` rejects whitespace-followed `'-'`) | `pure_public_api` | `ValidRuserSafe` · `WITNESS_H10_RUSER_OPT_INJECT` |
| `H11` | `CVE-2024-7594` | Slot 3 · Certs | `sshkey.c` (`sshkey_cert_check_authority` fail-closed `nprincipals == 0`) | `pure_public_api` | `CertPrincipalsFailClosedSafe` · `WITNESS_H11_CERT_EMPTY_PRINCIPALS` |
| `H12` | `CVE-2026-73281` | Slot 3 · Agent | `ssh-agent.c` (`process_extension` locked-agent `session-bind` gate) | `sole_tu_include` | `LockedAgentExtSafe` · `WITNESS_H12_LOCKED_AGENT_EXT_BYPASS` |

---

## 3. Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All `51` positive Lean modules under `lean/` (`50` project-owned + `1` verbatim vendored
`lean/Vendor/ConstellationCoreSingle.lean`, `161/161` Lake jobs) build under `leanprover/lean4:v4.37.0` [1]
with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib dependencies,
`0 sorry`, and `0 native_decide`.

### 3.1 Consuming `ConstellationCore v1.4.0` (`5/5` Pillars, `26` Canon Refs)

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.4.0`, commit `9d53e275f6b851b4f81688a805f0808e4b953492`,
`185,668 B`, `4,077` raw lines / `3,353` stripped code LOC, SHA-256
`7cff7b5aa04aeda8a9879a4b6f2dfd53acd5d7cc4a79c8c634dce6f159ba145d`, `PIN_VERIFIED`) is vendored
verbatim and consumed across five pillars (`rc trust-audit reuse-audit`: `0` duplicates, `0` errors):

- **`ConstellationCore.ByteSec` (`8` refs):** `noOverflowWindow` and bounded byte-window invariants
  for `sys_auth_passwd` (`H01`) and `urldecode` / `ssh_valid_ruser` (`H09`, `H10`).
- **`ConstellationCore.Protocol` (`6` refs):** `TransSys`, `Reachable`, and `ReachableFrom` proving
  irreversible `restricted` propagation (`authOptMerge_restricted_irreversible`) and initial
  strict-KEX invariant preservation (`strictKex_initial_no_extraneous`, `sshProtocolHardening_reachable`).
- **`ConstellationCore.CryptoPrim` (`4` refs):** Non-wrapping `UInt32` KEX sequence-number step
  bounds (`strictKexSeqStep_no_wrap`) and `UInt64` certificate validity-span non-overflow
  (`certValiditySpan_no_wrap`).
- **`ConstellationCore.MemLayout` (`5` refs):** Power-of-two packet frame alignment (`sshPacketFrameFits_sound`)
  and bounded certificate principal pointer allocation (`certPrincipalsAlloc_sound`).
- **`ConstellationCore.CertComb` (`3` refs):** `checkAll`, `checkAll_sound`, and `checkAllDistinctPairs`
  certifying the 12-entry boundary matrix (`twelveCveBoundaryChecks_all_pass`) and pairwise disjoint
  CVE IDs (`twelveCveIds_distinct`).

### 3.2 Exact Per-Module Axiom Table (`lean/VerifyAxioms.lean`)

Every project-owned public theorem is pinned via `#guard_msgs (whitespace := lax) in #print axioms`
in `lean/VerifyAxioms.lean` and locked verbatim against this table in `tests/test_openssh_codecert.py`:

| Module / Namespace | Public Theorems | Exact Axiom Footprint (`0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) |
| :--- | :---: | :--- |
| `OpenSSHCodeCert.Proofs.Slot1Auth` | `9` | `9` `[]`, `0` `[propext]` |
| `OpenSSHCodeCert.Proofs.Slot2Transport` | `9` | `7` `[]`, `2` `[propext]` |
| `OpenSSHCodeCert.Proofs.Slot3Crypto` | `8` | `6` `[]`, `2` `[propext]` |
| `OpenSSHCodeCert.Proofs.Compositional` | `8` | `8` `[]`, `0` `[propext]` |
| `OpenSSHCodeCert.BugInjection.Historical.*` (`H01`–`H12`) | `101` | `101` `[]`, `0` `[propext]` |
| `OpenSSHCodeCert.BugInjection` (`All.lean`) | `1` | `1` `[]`, `0` `[propext]` (`allTwelveHistoricalBugsDisproved`) |
| **Project-Owned Public Total (`VerifyAxioms.lean`)** | **136** | **132** `[]` · **4** `[propext]` · **0** other |
| Vendored `ConstellationCoreSingle.lean` (`v1.4.0`) | `193` | Pure-`Init` shared canon (`+35` private canon lemmas) |
| **Repository Public Theorem Total** | **329** | `0` Mathlib, `0 sorry`, `0 native_decide` |
| Palomar `lean/Challenge.lean` (`comparator.json`) | `35` `example`s · `38` pins | `34` `[]`, `4` `[propext]`; **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) |
| Lowercase Negative Controls (`lean/neg/neg_01..12.lean`) | **12 / 12** rejected (`rc = 1`) | Genuine kernel refutations (`0` syntax/import errors, `0` uppercase `Neg*`) |

---

## 4. Live C11 ASan+UBSan Differential Parity & Isolated CVE-Reintroduction

### 4.1 `110/110` Bit-Exact Parity Against Compiled `V_10_6_P2`

`lean/EmitGoldenVectors.lean` evaluates all three disjoint slot models directly inside Lean `4.37.0`
and emits `110` deterministic golden vectors (`36` Slot 1 + `32` Slot 2 + `42` Slot 3; `56` accept /
`54` reject; `8`–`12`/CVE; `110` distinct harness payloads) to `artifacts/golden_vectors.json`
(SHA-256 `6adcefc8e90b4a877d8c39877d6f4d4ce5e79f92565936c932b6767343699fd1`).
`harness/c11_parity_runner.py` links unmodified `V_10_6_P2` static archives (`libssh.a`,
`openbsd-compat/libopenbsd-compat.a`) and object units compiled under WSL2 `clang-18`
(`-std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`):

- **Agreement:** **`110 / 110`** (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches).
- **Runtime Sanitizers:** **`0`** ASan [2] errors, **`0`** UBSan errors,
  **`zero_day_embargo_triggered = false`**, verdict **`PASS_EXACT_PARITY`**.

### 4.2 Isolated `TemporaryDirectory()` `12/12` CVE-Reintroduction & Disjoint Harbor Seeds

Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` reverts each
surgical patch (`patches/H01.diff`..`patches/H12.diff`) inside an ephemeral `TemporaryDirectory()`,
rebuilds the modified OpenSSH compilation unit (`libssh.a` or standalone `.o`), relinks the
corresponding ASan+UBSan slot binary, and confirms **`12 / 12` `PASS_BUG_CAUGHT`** (`rc = 42` across
all 12 cases, `silent_pass_mirages = 0`, `compile_errors = 0`, **`live_repo_unchanged = true`**;
`artifacts/rc_cve_reintro_receipt.json`).

In addition, `scripts/emit_exports.py` emits:
- **`artifacts/hf_bug_injection_export.json`:** `12` schema-homogeneous v1.3 C11 bug-injection rows
  (`H01`–`H12`, `language = "c"`, `license = "MIT"`, `embargo_status = "clear_public_patched_upstream"`,
  3-way LF `patch_sha256` parity).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor benchmark seeds (`0`
  advisory overlap with `H01`–`H12`, all `9` `target_symbols` live-grep verified present at
  `V_10_6_P2` HEAD):
  - **`S1` (`OPENSSH-HARDENING-2025-CA313FEF`, `packet.c`):** Pre-authentication maximum packet/block ceiling (`ssh_packet_need_rekeying`, `ssh_packet_read_poll2`, `ssh_packet_set_rekey_limits`).
  - **`S2` (`OPENSSH-HARDENING-2026-F938C78D`, `sshkey.c`):** Maximum KDF rounds ceiling `1<<20` (`sshkey_private_deserialize`, `sshkey_private_to_blob2`).
  - **`S3` (`OPENSSH-HARDENING-2026-E27B6CC2`, `scp.c`):** Reject embedded NUL bytes in legacy `scp -O` filenames (`sink`, `okname`).
  - **`S4` (`OPENSSH-HARDENING-2026-769728B8`, `sandbox-seccomp-filter.c`):** Restrict seccomp `mremap(2)` to `MREMAP_MAYMOVE` (`ssh_sandbox_child`, `ssh_sandbox_init`).

---

## 5. Anti-Goodhart Dual-TCB Summary & Limitations

Post-freeze Dual-TCB auditing (`scripts/trust_audit.py --repo . --self-test --write artifacts/trust_boundary_report.json`,
`63` code files; full breakdown and `+67`-LOC `rc trust-audit boundary` reconciliation in
[`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)) establishes:

- **Stratum 1 — Tier-1 Security Spec (`SecuritySpec.lean`):** **`104`** LOC (**`1.6099%`** of `6,460`
  project-owned LOC `<= 5.00%`; `0` Lean holes, `0` dangerous C calls, `0` forbidden Python calls).
- **Stratum 2 — Tier-2 Executable Models (`4` files):** **`463`** LOC (`7.1672%`; combined Tier-1 +
  Tier-2 manual audit surface = `567 / 6,460 = 8.7771%`).
- **Stratum 3 — Disjoint Lean Proofs (`45` files):** **`1,580`** LOC (`24.4582%`).
- **Stratum 4 — Safe Host Code (`5` C11 `1,435` LOC + `7` Python `2,878` LOC):** **`4,313`** LOC (`66.7647%`).
- **4-Strata Project-Owned Sum:** `104 + 463 + 1,580 + 4,313 = 6,460` LOC (`100.0000%`,
  `anti_goodhart_vendor_excluded = true`).
- **5-Strata Full-Repo Sum (+ Stratum 5 Vendored Canon `3,353` LOC):** **`9,813`** LOC (full-repo
  Tier-1 ratio `1.0598%`, informational only), plus `8/8` hard-negative self-test checks passing.

**Limitations:** (1) Lean proofs verify source-level models rather than machine code emitted by
`clang-18`; compiler codegen, ASan/UBSan runtime, and Linux libc remain in the execution TCB.
(2) `110/110` differential parity and `12/12` TempDir CVE-reintroduction kills empirically ground
the Tier-2 models against `V_10_6_P2` but are not an automatic C11-to-Lean syntactic refinement
proof. (3) Four invariants (`H04`, `H07`, `H08`, `H12`) use direct TU `#include` to invoke
file-`static` C functions (`server_request_tun`, `session_auth_agent_req`, `verify_host_key_callback`,
`process_extension`) without editing upstream source. (4) Constant-time side channels, external
PAM/GSSAPI modules, and OS kernel seccomp/privsep scheduling are outside scope.

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, 2021. DOI: `https://doi.org/10.1007/978-3-030-79876-5_37`

[2] K. Serebryany, D. Bruening, A. Potapenko, and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC '12)*, pp. 309–318, 2012.

[3] T. Ylonen and C. Lonvick, "The Secure Shell (SSH) Transport Layer Protocol," IETF RFC 4253, January 2006. DOI: `https://doi.org/10.17487/RFC4253`

[4] T. Ylonen and C. Lonvick, "The Secure Shell (SSH) Authentication Protocol," IETF RFC 4252, January 2006. DOI: `https://doi.org/10.17487/RFC4252`

[5] T. Ylonen and C. Lonvick, "The Secure Shell (SSH) Connection Protocol," IETF RFC 4254, January 2006. DOI: `https://doi.org/10.17487/RFC4254`

[6] F. Bäumer, M. Brinkmann, and J. Schwenk, "Terrapin Attack: Breaking SSH Channel Integrity by Sequence Number Manipulation," in *33rd USENIX Security Symposium (USENIX Security 24)*, pp. 3421–3438, 2024.

---

## Attribution & Non-Affiliation Disclaimer

Independent personal research by **Jordan D. Endres** (`Independent Researcher`, Madison, WI ·
ORCID `0009-0007-1081-324X` · [`jordanendres.com`](https://jordanendres.com)) with AI assistance
from **Gemini 4 Neon (XHigh)**; all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/` disproofs,
`lean/neg/` kernel refutations, live C11 ASan+UBSan differential parity runs, isolated
`TemporaryDirectory()` CVE-reintroduction runs, and `5/5` independent kernel replays were
independently machine-verified. Not affiliated with, endorsed by, or sponsored by the OpenSSH
Project, the OpenBSD Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature /
Nature Portfolio.
