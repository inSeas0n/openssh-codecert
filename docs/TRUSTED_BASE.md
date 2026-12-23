# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`OpenSSHCodeCert` partitions human-audited security specifications, line-anchored executable models,
machine-checked Pure-`Init` Lean `4.37.0` proofs, safe host verification harnesses, and vendored
shared proof libraries under a strict **post-freeze Anti-Goodhart Dual-TCB accounting contract**
computed directly from [`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json)
after freezing all `.lean`, `.c`, `.h`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`63` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.4.0` canon (`3,353` stripped code LOC) is **strictly
excluded** from both the numerator and denominator of the project-owned Tier-1 audit budget
(`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`6,460` LOC across `62` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/OpenSSHCodeCert/Spec/SecuritySpec.lean`](../lean/OpenSSHCodeCert/Spec/SecuritySpec.lean) (`1` file, `H01`–`H12` + `AllTwelveOpenSSHInvariantsHold`) | **104** | **1.6099%** (`<= 5.00%`) | Direct line-by-line human review (`4.8440%` of `2,147` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/OpenSSHCodeCert/Spec/{Slot1Auth,Slot2Transport,Slot3Crypto,VectorSchema}.lean` (`4` files) | **463** | **7.1672%** | Line-anchored semantic correspondence vs. pinned `V_10_6_P2` + `110/110` live ASan+UBSan golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`4` files, `570` LOC), `BugInjection/{All,Historical/H01..H12/*}.lean` (`37` files, `517` LOC), `{OpenSSHCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files, `493` LOC) (`45` files) | **1,580** | **24.4582%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`136` project public theorems: `132 []`, `4 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `5` C11 harness files (`1,435` LOC) + `7` Python runner/audit/verifier/test files (`2,878` LOC) (`12` files) | **4,313** | **66.7647%** | Live WSL2 `clang-18` ASan+UBSan parity (`110/110`), isolated `TemporaryDirectory()` CVE-reintro (`12/12`), deterministic replay & `8/8` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`104 + 463 + 1,580 + 4,313 = 6,460` LOC (`62` project files)** | **6,460** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `567 / 6,460 = 8.7771%`** (`partition_sum_exact = true`) |

### 1.2 Full 5-Strata Repository Total (`9,813` LOC across `63` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `62` project-owned `.lean`, `.c`, `.h`, and `.py` files | **6,460** | **65.8310%** | Tier-1 (`104`), Tier-2 (`463`), Disjoint Proofs (`1,580`), Safe Host (`4,313`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.4.0`, verbatim unmodified, `185,668 B`, `4,077` raw lines, `193` public canon theorems) | **3,353** | **34.1690%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`7cff7b5a...145d`, commit `9d53e275...3492`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`6,460 + 3,353 = 9,813` LOC (`63` frozen code files)** | **9,813** | **100.0000%** | **Full-repo Tier-1 ratio: `104 / 9,813 = 1.0598%`** (informational only; gate enforced on `1.6099%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `lean_holes_found = {}` (`0` occurrences of `sorry`, `sorryAx`, `admit`, `native_decide` across all `51` positive `.lean` modules), `c_dangerous_calls_found = {}` (`0` occurrences of `system`, `popen`, `execve`, `execl`, `execlp`, `execvp`), and `python_forbidden_calls_found = {}` (`0` occurrences of `eval`, `exec`, `__import__`, `os.system`, `os.popen`, `pickle.loads` via zero-exemption stdlib `tokenize`).
- **Hard-Negative Self-Test (`8/8` Passed):** `anti_goodhart_vendor_excluded`, `reject_c_comment_string_literal_mask`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_lean_hole_after_string_literal`, `reject_python_eval_after_string_literal`, `reject_silent_pass_mirage`, and `reject_corrupt_patch_apply`.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) scan the
exact same **`63`** code files (`51` positive `.lean` + `5` C11 `.c`/`.h` + `7` Python `.py`),
reporting `0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0` (`PASS_BOUNDARY_WITHIN_BUDGET`):

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `63` | `63` | `0` (identical file set; `third_party/` and `lean/neg/` excluded) |
| **Lean Code LOC (`51` files)** | `5,500` (`104 + 463 + 1,580 + 3,353`) | `5,500` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity) |
| **Safe Host LOC (`12` files)** | `4,313` (`1,435` C11 + `2,878` Python) | `4,246` (`safe_host_loc`) | **`+67` LOC** — `rc` strips Python triple-quoted docstrings (`"""..."""`), whereas `scripts/trust_audit.py` strips `#` comments only and audits all non-comment/non-string Python tokens via `tokenize` |
| **Full-Repo Code LOC** | `9,813` | `9,746` (`total_loc`) | **`+67` LOC** (100% attributable to Python docstrings above) |

## 2. Line-Anchored Tier-2 Model & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`463` LOC across `4` Files)

| Tier-2 Model File | Code LOC | Pinned `V_10_6_P2` Source Anchor | Covered CVEs |
| :--- | :---: | :--- | :--- |
| [`lean/OpenSSHCodeCert/Spec/Slot1Auth.lean`](../lean/OpenSSHCodeCert/Spec/Slot1Auth.lean) | **131** | `auth-passwd.c`, `auth-options.c`, `servconf.c`, `serverloop.c` | `H01`, `H02`, `H03`, `H04` |
| [`lean/OpenSSHCodeCert/Spec/Slot2Transport.lean`](../lean/OpenSSHCodeCert/Spec/Slot2Transport.lean) | **124** | `packet.c`, `kex.c`, `session.c`, `sshconnect2.c` | `H05`, `H06`, `H07`, `H08` |
| [`lean/OpenSSHCodeCert/Spec/Slot3Crypto.lean`](../lean/OpenSSHCodeCert/Spec/Slot3Crypto.lean) | **156** | `misc.c`, `readconf.c`, `sshkey.c`, `ssh-agent.c` | `H09`, `H10`, `H11`, `H12` |
| [`lean/OpenSSHCodeCert/Spec/VectorSchema.lean`](../lean/OpenSSHCodeCert/Spec/VectorSchema.lean) | **52** | Shared Lean golden-vector JSON schema & deterministic serializer | `H01`–`H12` |
| **Tier-2 Subtotal** | **463** | **17 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`110 / 110` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`4,313` LOC across `12` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/c11_common.h`](../harness/c11_common.h) | C11 | **147** | Shared stdin TSV sentinel (`__NULL__`/`__EMPTY__`/`__HEX__:`) decoder & `RESULT` formatter |
| [`harness/c11_slot1_auth.c`](../harness/c11_slot1_auth.c) | C11 | **450** | Live ASan+UBSan Slot 1 evaluator & witnesses (`H01`–`H04`) |
| [`harness/c11_slot2_session_bridge.c`](../harness/c11_slot2_session_bridge.c) | C11 | **139** | Isolated server-TU bridge for `session.c` (`H07`) separating server and client globals |
| [`harness/c11_slot2_transport.c`](../harness/c11_slot2_transport.c) | C11 | **365** | Live ASan+UBSan Slot 2 evaluator & witnesses (`H05`–`H08`) |
| [`harness/c11_slot3_crypto.c`](../harness/c11_slot3_crypto.c) | C11 | **334** | Live ASan+UBSan Slot 3 evaluator & witnesses (`H09`–`H12`) |
| [`harness/c11_parity_runner.py`](../harness/c11_parity_runner.py) | Python | **622** | WSL2 `clang-18` ASan+UBSan cache builder, `110/110` parity scorer & witness dispatcher |
| [`scripts/build_comparator.py`](../scripts/build_comparator.py) | Python | **100** | Deterministic Palomar `comparator.json` & `comparator/openssh-codecert.json` builder |
| [`scripts/emit_exports.py`](../scripts/emit_exports.py) | Python | **384** | Emits `cve_reintro_spec.json`, `hf_bug_injection_export.json` & `codecert_bench_seeds.json` |
| [`scripts/run_cve_reintro.py`](../scripts/run_cve_reintro.py) | Python | **233** | Isolated `TemporaryDirectory()` `12/12` CVE-reintroduction callback & standalone runner |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **442** | Anti-Goodhart Dual-TCB scanner, literal-aware Lean/C11/Python lexers & `8/8` self-test |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **691** | Deterministic single-entry `--strict` verifier (`artifacts/verify_all_report.json`) |
| [`tests/test_openssh_codecert.py`](../tests/test_openssh_codecert.py) | Python | **406** | Fail-closed `pytest` suite locking pins, Lean axioms, parity, CVE-reintro, TCB & hygiene |

## 3. Explicit White-Box Instrumentation Boundary (`6 + 2 + 4 = 12` CVEs)

All C11 harnesses link directly against ASan+UBSan-compiled `libssh.a`, `openbsd-compat/libopenbsd-compat.a`,
and unmodified `V_10_6_P2` object units (`clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`).
The `boundary_tiers` classification below matches [`artifacts/c11_parity_receipt.json`](../artifacts/c11_parity_receipt.json) 1-to-1:

| Boundary Tier (`c11_parity_receipt.json`) | Count | CVEs | Harness Binary | Exact Mechanism & Upstream Interface |
| :--- | :---: | :--- | :--- | :--- |
| **`pure_public_api`** | **6 / 12** | `H02`, `H05`, `H06`, `H09`, `H10`, `H11` | `c11_slot1_auth` (`H02`), `c11_slot2_transport` (`H05`, `H06`), `c11_slot3_crypto` (`H09`, `H10`, `H11`) | Directly invokes compiled OpenSSH public library functions with zero `.c` inclusion: `sshauthopt_merge` (`H02`), `ssh_packet_read_poll_seqnr` (`H05`), `ssh_packet_read_poll_seqnr` + `kex_protocol_error` (`H06`), `parse_uri` -> `urldecode` (`H09`), `ssh_valid_ruser` (`H10`), and `sshkey_cert_check_authority` (`H11`). |
| **`linked_openssh_internal`** | **2 / 12** | `H01`, `H03` | `c11_slot1_auth` (`H01`, `H03`) | Links compiled `auth-passwd.o` (`sys_auth_passwd`, `H01`) and `servconf.o` (`copy_set_server_options`, `H03`) directly with zero `.c` inclusion. |
| **`sole_tu_include`** | **4 / 12** | `H04`, `H07`, `H08`, `H12` | `c11_slot1_auth` (`H04`), `c11_slot2_transport` + `c11_slot2_session_bridge` (`H07`, `H08`), `c11_slot3_crypto` (`H12`) | Direct `#include` of unmodified upstream C files solely to reach file-`static` functions without editing upstream source: `serverloop.c` (`static server_request_tun`, `H04`), `session.c` (`static session_auth_agent_req` & `session_setup_x11fwd` isolated in `c11_slot2_session_bridge.c`, `H07`), `sshconnect2.c` (`static verify_host_key_callback`, `H08`), and `ssh-agent.c` (`static process_extension`, `H12`). |

## 4. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `136` project public theorems (`132 []`, `4 [propext]`)
   and `193` vendored canon theorems compile in Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorryAx`,
   `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `38` headline pins in
   `lean/Challenge.lean` replay across `5/5` independent kernels (`con-leche`, `con-ron`,
   `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
2. **Compiler & Runtime TCB:** We trust WSL2 `clang-18`, the ASan/UBSan runtime
   (`-fno-sanitize=function` for indirect dispatch tables), OpenSSL `libcrypto`, `zlib`, `libcrypt`,
   and the x86_64 LP64 Linux libc runtime.
3. **Model-to-C11 Correspondence Boundary:** Executable differential parity (`110/110`, `r = 1.0`)
   and `12/12` isolated `TemporaryDirectory()` CVE-reintroduction kills ground the Tier-2 Lean models
   empirically against live `V_10_6_P2`, but do not constitute an automatic syntactic C11-to-Lean
   refinement proof.
4. **Scoped Invariants & Explicit Exclusions:** Each proof covers the exact patched guard invariant
   for its CVE (`H01`–`H12`) on single-threaded deterministic executions. Microarchitectural
   constant-time side channels, PAM/GSSAPI external authentication modules, OS kernel seccomp/pledge
   enforcement, and multi-process privsep IPC scheduling beyond the modeled entry points are outside
   the verified scope.
