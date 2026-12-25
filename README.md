<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="OpenSSHCodeCert v1.0.0: Pure-Init Lean 4.37.0 and C11 ASan/UBSan Real-Code Formal Verification Suite for openssh/openssh-portable V_10_6_P2" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25448872) · [`openssl-codecert`](https://doi.org/10.5281/zenodo.25552947) · [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# OpenSSHCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `openssh/openssh-portable` (`V_10_6_P2`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![C11 Parity](https://img.shields.io/badge/C11%20ASan%2BUBSan-110%2F110%20(r%3D1.0)-7C3AED)](artifacts/c11_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-12%2F12%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-1.6099%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

**Zenodo DOI:** [`10.5281/zenodo.25631989`](https://doi.org/10.5281/zenodo.25631989) (Concept [`25631988`](https://doi.org/10.5281/zenodo.25631988)).

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and non-vacuity disproof suite targeting **`openssh/openssh-portable`**
pinned read-only at release tag **`V_10_6_P2`** (`OpenSSH_10.6p2`, `d449e662b6b8b8cb20e852d8084c269af1c5e8f1`,
`2026-11-05`). Consumes verbatim vendored **`ConstellationCore v1.4.0`** across `5` pillars
(`ByteSec`, `Protocol`, `CryptoPrim`, `MemLayout`, `CertComb`; `26` refs) and bridges Lean `4.37.0`
directly to live `libssh.a` compiled under WSL2 `clang-18` ASan+UBSan (`PASS_EXACT_PARITY`,
`zero_day_embargo_triggered = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **161 / 161** Lake jobs (`51` positive modules: `50` project + `1` vendored `ConstellationCore v1.4.0`), **136** project public theorems (`132 []`, `4 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **193** canon = **329** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **35** anonymous `example`s, **38** `#guard_msgs` pins (`34 []`, `4 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live C11 ASan+UBSan Parity** | **110 / 110** Lean-emitted vectors (`56` accept / `54` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors) across 3 disjoint slot binaries | [`artifacts/c11_parity_receipt.json`](artifacts/c11_parity_receipt.json) · [`harness/c11_parity_runner.py`](harness/c11_parity_runner.py) |
| **`BugInjection/` & Isolated CVE-Reintro** | **12 / 12** constructive disproofs (`0 sorry`) + **12 / 12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`; `6` public API, `2` linked internal, `4` TU include) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`63` Code Files)** | **Tier-1:** `104` LOC (**`1.6099%`** `<= 5.00%` of `6,460` project LOC) · **Tier-2:** `463` LOC · **Proofs:** `1,580` LOC · **Safe Host:** `4,313` LOC · **Vendor (`3,353` LOC):** excluded (`9,813` full-repo, `1.0598%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **12 / 12** lowercase `lean/neg/neg_01..12.lean` kernel refutations (`rc = 1`); **8 / 8** hard-negative `trust_audit` self-tests; **17** pinned upstream files; **12** v1.3 HF rows + **4** disjoint Harbor seeds (`S1`–`S4`, `0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `12 / 12` Certified Advisory Matrix (`V_10_6_P2`)

| ID | Advisory | Upstream C11 Target | Harness Boundary | Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-123158` | `auth-passwd.c` (`sys_auth_passwd`) | `linked_openssh_internal` | `WITNESS_H01_PASSWD_SHORT_HASH_BYPASS` |
| `H02` | `CVE-2026-106586` | `auth-options.c` (`sshauthopt_merge`) | `pure_public_api` | `WITNESS_H02_AUTHOPT_RESTRICT_DROP` |
| `H03` | `CVE-2026-106587` | `servconf.c` (`copy_set_server_options`) | `linked_openssh_internal` | `WITNESS_H03_SERVCONF_NONE_NOT_CLEARED` |
| `H04` | `CVE-2026-73283` | `serverloop.c` (`server_request_tun`) | `sole_tu_include` | `WITNESS_H04_TUN_RESTRICT_BYPASS` |
| `H05` | `CVE-2025-26466` | `packet.c` (`ssh_packet_read_poll_seqnr`) | `pure_public_api` | `WITNESS_H05_PREAUTH_PING_PONG` |
| `H06` | `CVE-2023-48795` | `kex.c`, `packet.c` (Terrapin strict KEX) | `pure_public_api` | `WITNESS_H06_STRICT_KEX_EXTRANEOUS` |
| `H07` | `CVE-2025-32728` | `session.c` (`session_auth_agent_req` / `x11fwd`) | `sole_tu_include` | `WITNESS_H07_DISABLE_FORWARDING_BYPASS` |
| `H08` | `CVE-2025-26465` | `sshconnect2.c` (`verify_host_key_callback`) | `sole_tu_include` | `WITNESS_H08_HOSTKEY_VERIFY_RC_BYPASS` |
| `H09` | `CVE-2025-61985` | `misc.c` (`urldecode`) | `pure_public_api` | `WITNESS_H09_URLDECODE_NUL_BYPASS` |
| `H10` | `CVE-2026-35386` | `readconf.c` (`ssh_valid_ruser`) | `pure_public_api` | `WITNESS_H10_RUSER_OPT_INJECT` |
| `H11` | `CVE-2024-7594` | `sshkey.c` (`sshkey_cert_check_authority`) | `pure_public_api` | `WITNESS_H11_CERT_EMPTY_PRINCIPALS` |
| `H12` | `CVE-2026-73281` | `ssh-agent.c` (`process_extension`) | `sole_tu_include` | `WITNESS_H12_LOCKED_AGENT_EXT_BYPASS` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (`openssh-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
python scripts/trust_audit.py --repo . --self-test --pretty
python scripts/verify_all.py --strict
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)**; all Lean `4.37.0` proofs, disproofs, negative controls, C11 ASan+UBSan parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `openssh/openssh-portable` remains under its `LICENCE` (`BSD-2-Clause AND ISC`).
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the OpenSSH Project, the OpenBSD Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
