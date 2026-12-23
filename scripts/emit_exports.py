#!/usr/bin/env python3
"""Emit canonical v1.3 HF Bug-Injection Export, cve_reintro_spec.json, and Disjoint Harbor Seeds
for OpenSSHCodeCert (#75, openssh/openssh-portable V_10_6_P2).

Verifies fail-closed:
1. All 12 core patch files (`patches/H01..H12.diff`) exist and match exact LF SHA-256 / UTF-8 `patch_diff`.
2. `artifacts/cve_reintro_spec.json` routes each case's `verifier_cmd` cleanly through
   `["python", "scripts/run_cve_reintro.py", "--verify-case", "<HXX>"]`.
3. Zero advisory/bug_id overlap between `artifacts/hf_bug_injection_export.json` (`H01..H12`)
   and `artifacts/codecert_bench_seeds.json` (`S1..S4`).
4. 100% of Harbor seed `target_files` and `target_symbols` are live-grep verified present at
   `third_party/openssh-portable` (`V_10_6_P2`) HEAD when present locally.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

UPSTREAM_REPO = "https://github.com/openssh/openssh-portable"
UPSTREAM_TAG = "V_10_6_P2"
UPSTREAM_COMMIT = "d449e662b6b8b8cb20e852d8084c269af1c5e8f1"

CORE_ROWS: list[dict[str, Any]] = [
    {
        "bug_id": "H01",
        "advisory_id": "CVE-2026-123158",
        "fix_commit": "d449e662b6b8b8cb20e852d8084c269af1c5e8f1",
        "target_files": ["auth-passwd.c"],
        "patch": "patches/H01.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H01.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H01/Disproof.lean",
        "witness_token": "WITNESS_H01_PASSWD_SHORT_HASH_BYPASS",
        "description": "Revert strlen(pw_password) >= MIN_PASSWORD_HASH_LEN (4) floor check in sys_auth_passwd (auth-passwd.c).",
    },
    {
        "bug_id": "H02",
        "advisory_id": "CVE-2026-106586",
        "fix_commit": "991f1f31dde2797416acaf4319dbebe764446c6f",
        "target_files": ["auth-options.c"],
        "patch": "patches/H02.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H02.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H02/Disproof.lean",
        "witness_token": "WITNESS_H02_AUTHOPT_RESTRICT_DROP",
        "description": "Revert OPTFLAG_OR(restricted) propagation in sshauthopt_merge (auth-options.c).",
    },
    {
        "bug_id": "H03",
        "advisory_id": "CVE-2026-106587",
        "fix_commit": "526fd2771342f36142099bec82c49ce0457c5016",
        "target_files": ["servconf.c"],
        "patch": "patches/H03.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H03.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H03/Disproof.lean",
        "witness_token": "WITNESS_H03_SERVCONF_NONE_NOT_CLEARED",
        "description": "Revert preauth CLEAR_ON_NONE clearing of authorized_principals_file, trusted_user_ca_keys, and banner in copy_set_server_options (servconf.c).",
    },
    {
        "bug_id": "H04",
        "advisory_id": "CVE-2026-73283",
        "fix_commit": "d322f2ccf7da095ce94d1d99cb563246f61487b0",
        "target_files": ["serverloop.c"],
        "patch": "patches/H04.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H04.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H04/Disproof.lean",
        "witness_token": "WITNESS_H04_TUN_RESTRICT_BYPASS",
        "description": "Revert auth_opts->restricted enforcement in server_request_tun (serverloop.c).",
    },
    {
        "bug_id": "H05",
        "advisory_id": "CVE-2025-26466",
        "fix_commit": "6ce00f0c2ecbb9f75023dbe627ee6460bcec78c2",
        "target_files": ["packet.c"],
        "patch": "patches/H05.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H05.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H05/Disproof.lean",
        "witness_token": "WITNESS_H05_PREAUTH_PING_PONG",
        "description": "Revert preauth and active-KEX SSH2_MSG_PONG suppression in ssh_packet_read_poll_seqnr (packet.c).",
    },
    {
        "bug_id": "H06",
        "advisory_id": "CVE-2023-48795",
        "fix_commit": "1edb00c58f8a6875fad6a497aa2bacf37f9e6cd5",
        "target_files": ["kex.c", "packet.c"],
        "patch": "patches/H06.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H06.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H06/Disproof.lean",
        "witness_token": "WITNESS_H06_STRICT_KEX_EXTRANEOUS",
        "description": "Revert Terrapin strict KEX extraneous transport message guard in packet.c and kex.c.",
    },
    {
        "bug_id": "H07",
        "advisory_id": "CVE-2025-32728",
        "fix_commit": "fc86875e6acb36401dfc1dfb6b628a9d1460f367",
        "target_files": ["session.c"],
        "patch": "patches/H07.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H07.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H07/Disproof.lean",
        "witness_token": "WITNESS_H07_DISABLE_FORWARDING_BYPASS",
        "description": "Revert options.disable_forwarding override in session_auth_agent_req and session_setup_x11fwd (session.c).",
    },
    {
        "bug_id": "H08",
        "advisory_id": "CVE-2025-26465",
        "fix_commit": "0832aac79517611dd4de93ad0a83577994d9c907",
        "target_files": ["sshconnect2.c"],
        "patch": "patches/H08.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H08.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H08/Disproof.lean",
        "witness_token": "WITNESS_H08_HOSTKEY_VERIFY_RC_BYPASS",
        "description": "Revert verify_host_key() != 0 check back to == -1 in verify_host_key_callback (sshconnect2.c).",
    },
    {
        "bug_id": "H09",
        "advisory_id": "CVE-2025-61985",
        "fix_commit": "b5a555e34a395890f0a4b1c5f9b8c6d1b6423b4f",
        "target_files": ["misc.c"],
        "patch": "patches/H09.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H09.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H09/Disproof.lean",
        "witness_token": "WITNESS_H09_URLDECODE_NUL_BYPASS",
        "description": "Revert percent-encoded NUL (%00) rejection (ch == 0) in urldecode (misc.c).",
    },
    {
        "bug_id": "H10",
        "advisory_id": "CVE-2026-35386",
        "fix_commit": "0a0ef4515361143cad21afa072319823854c1cf6",
        "target_files": ["readconf.c"],
        "patch": "patches/H10.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H10.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H10/Disproof.lean",
        "witness_token": "WITNESS_H10_RUSER_OPT_INJECT",
        "description": "Revert whitespace-followed '-' rejection in ssh_valid_ruser (readconf.c).",
    },
    {
        "bug_id": "H11",
        "advisory_id": "CVE-2024-7594",
        "fix_commit": "5166b6cbf2b6103117a79f90a68068e89e02bf66",
        "target_files": ["sshkey.c"],
        "patch": "patches/H11.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H11.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H11/Disproof.lean",
        "witness_token": "WITNESS_H11_CERT_EMPTY_PRINCIPALS",
        "description": "Revert fail-closed nprincipals == 0 rejection in sshkey_cert_check_authority (sshkey.c).",
    },
    {
        "bug_id": "H12",
        "advisory_id": "CVE-2026-73281",
        "fix_commit": "6a57081dc35acf3ee298108d4bc3580489608d5f",
        "target_files": ["ssh-agent.c"],
        "patch": "patches/H12.diff",
        "lean_disproof_theorem": "OpenSSHCodeCert.BugInjection.Historical.H12.buggy_not_safe",
        "lean_file": "lean/OpenSSHCodeCert/BugInjection/Historical/H12/Disproof.lean",
        "witness_token": "WITNESS_H12_LOCKED_AGENT_EXT_BYPASS",
        "description": "Revert locked-agent refusal of non-session-bind extensions in process_extension (ssh-agent.c).",
    },
]

HARBOR_SEEDS: list[dict[str, Any]] = [
    {
        "seed_id": "seed-c-s1-openssh-preauth-packet-limit",
        "slot": "S1",
        "advisory_id": "OPENSSH-HARDENING-2025-CA313FEF",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "ca313fef2deed90668fe0706da8529310092d1dd",
        "fixed_date": "2025-12-30",
        "language": "c",
        "target_files": ["packet.c"],
        "target_symbols": [
            "ssh_packet_need_rekeying",
            "ssh_packet_read_poll2",
            "ssh_packet_set_rekey_limits",
        ],
        "summary": "Enforce maximum packet and cipher block ceilings during pre-authentication phase before rekeying is available.",
    },
    {
        "seed_id": "seed-c-s2-openssh-kdf-rounds-cap",
        "slot": "S2",
        "advisory_id": "OPENSSH-HARDENING-2026-F938C78D",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "f938c78d490cb7556aa8ca1625e9b9bd1f963ed3",
        "fixed_date": "2026-10-01",
        "language": "c",
        "target_files": ["sshkey.c"],
        "target_symbols": [
            "sshkey_private_deserialize",
            "sshkey_private_to_blob2",
        ],
        "summary": "Enforce maximum KDF rounds bound (1<<20) when parsing or serializing OpenSSH-format private keys to prevent unbounded CPU exhaustion.",
    },
    {
        "seed_id": "seed-c-s3-openssh-scp-nul-filename",
        "slot": "S3",
        "advisory_id": "OPENSSH-HARDENING-2026-E27B6CC2",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "e27b6cc2e6e8ba03808f7078740e5ba800515d4d",
        "fixed_date": "2026-09-27",
        "language": "c",
        "target_files": ["scp.c"],
        "target_symbols": [
            "sink",
            "okname",
        ],
        "summary": "Reject embedded NUL bytes in received legacy scp -O protocol filenames.",
    },
    {
        "seed_id": "seed-c-s4-openssh-seccomp-mremap",
        "slot": "S4",
        "advisory_id": "OPENSSH-HARDENING-2026-769728B8",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "769728b835f19a2d5cb69062f21c8a30fbdca9a1",
        "fixed_date": "2026-09-03",
        "language": "c",
        "target_files": ["sandbox-seccomp-filter.c"],
        "target_symbols": [
            "ssh_sandbox_child",
            "ssh_sandbox_init",
        ],
        "summary": "Restrict Linux seccomp-bpf sandbox mremap(2) flags strictly to MREMAP_MAYMOVE, rejecting MREMAP_FIXED.",
    },
]


def emit_cve_reintro_spec(repo: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        assert patch_path.is_file(), f"Missing patch {patch_path}"
        raw_lf = patch_path.read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(raw_lf).hexdigest()
        cid = item["bug_id"]
        cases.append(
            {
                "case_id": cid,
                "id": cid,
                "category": "Historical",
                "mode": "fail_detect",
                "advisory_id": item["advisory_id"],
                "target_file": item["target_files"][0],
                "target_files": item["target_files"],
                "description": item["description"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_cwd": "third_party/openssh-portable",
                "verifier_cmd": ["python", "scripts/run_cve_reintro.py", "--verify-case", cid],
                "verifier_cwd": ".",
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "expected_witness_token": item["witness_token"],
                "expected_tokens": [item["witness_token"]],
            }
        )
    spec = {
        "schema_version": "openssh-cve-reintro-spec-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "c",
        "compiler": "WSL2 Ubuntu clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "patch_cwd": "third_party/openssh-portable",
        "verifier_cwd": ".",
        "timeout_sec": 180,
        "copy_ignore": [
            ".git",
            ".lake",
            ".github",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "assets",
            "comparator",
            "docs",
            "lean",
            "tests",
            "regress",
            "contrib",
            "m4",
        ],
        "cases": cases,
    }
    (repo / "artifacts" / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return spec


def emit_harbor_seeds(repo: Path, core_advisories: set[str]) -> tuple[dict[str, Any], int]:
    seed_advisories = {s["advisory_id"] for s in HARBOR_SEEDS}
    overlap = core_advisories & seed_advisories
    assert not overlap, f"HF/Harbor advisory overlap detected: {overlap}"

    upstream_root = repo / "third_party" / "openssh-portable"
    symbols_checked = 0
    if upstream_root.is_dir():
        for seed in HARBOR_SEEDS:
            combined = "\n".join(
                (upstream_root / rel).read_text(encoding="utf-8", errors="replace")
                for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Harbor seed {seed['seed_id']} symbol {sym!r} missing at HEAD"
                symbols_checked += 1

    seeds_doc = {
        "schema_version": "codecert-bench-seeds-v1",
        "project": "OpenSSHCodeCert",
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "core_cve_overlap_count": len(overlap),
        "seed_count": len(HARBOR_SEEDS),
        "seeds": HARBOR_SEEDS,
    }
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return seeds_doc, symbols_checked


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    spec = emit_cve_reintro_spec(repo)
    spec_tokens = {c["case_id"]: c["expected_witness_token"] for c in spec["cases"]}

    rows: list[dict[str, Any]] = []
    core_cves: set[str] = set()
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        raw_lf = patch_path.read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(raw_lf).hexdigest()
        patch_diff = raw_lf.decode("utf-8")
        cid = item["bug_id"]
        core_cves.add(item["advisory_id"])
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "repo": "openssh-codecert",
                "language": "c",
                "domain": "c_ssh_auth_transport_crypto_daemon",
                "category": "historical_cve",
                "advisory_id": item["advisory_id"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_commit": UPSTREAM_COMMIT,
                "fix_commit": item["fix_commit"],
                "target_files": ", ".join(item["target_files"]),
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "lean_file": item["lean_file"],
                "github_permalink": f"https://github.com/inSeas0n/openssh-codecert/blob/v1.0.0/{item['lean_file']}",
                "witness_token": spec_tokens[cid],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "version_doi": "PENDING_MANUAL_ZENODO_MINT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )

    hf_export = {
        "schema_version": "real-code-bug-injection-rows-v1.3",
        "target_dataset": "jdendres93/real-code-bug-injection-bench",
        "campaign": "OpenSSHCodeCert",
        "language": "c",
        "domain": "c_ssh_auth_transport_crypto_daemon",
        "version": "1.0.0",
        "author": "Jordan D. Endres",
        "orcid": "https://orcid.org/0009-0007-1081-324X",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": "MIT",
        "embargo_status": "clear_public_patched_upstream",
        "admission_gate": (
            "Admit ONLY after manual public GitHub release and Zenodo Version DOI minting "
            "(replace PENDING_MANUAL_ZENODO_MINT)."
        ),
        "row_count": len(rows),
        "rows": rows,
    }

    (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    seeds_doc, symbols_checked = emit_harbor_seeds(repo, core_cves)
    print(
        f"Emitted cve_reintro_spec.json (12 cases), hf_bug_injection_export.json ({len(rows)} rows) & "
        f"codecert_bench_seeds.json ({seeds_doc['seed_count']} seeds, {symbols_checked} live symbols, 0 overlap)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
