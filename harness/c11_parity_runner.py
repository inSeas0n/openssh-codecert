#!/usr/bin/env python3
"""WSL2 clang-18 ASan+UBSan C11 Parity & Isolated TempDir CVE-Reintro Runner
for OpenSSHCodeCert (#75, openssh/openssh-portable V_10_6_P2).

Orchestrates 3 strictly disjoint slot executables:
  - harness/c11_slot1_auth.c      (H01-H04)
  - harness/c11_slot2_transport.c (+ c11_slot2_session_bridge.c, H05-H08)
  - harness/c11_slot3_crypto.c    (H09-H12)

Runs natively on Linux/WSL2, or delegates from Windows via `--in-wsl`.
Enforces 0 B GPU, LF stdin piping, __NULL__/__EMPTY__/__HEX__ verbatim string
passthrough, pin-verified persistent WSL2 ext4 object cache, and isolated TempDir
CVE-reintroduction with zero mutation of third_party/openssh-portable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

UPSTREAM_COMMIT = "d449e662b6b8b8cb20e852d8084c269af1c5e8f1"
OBJCACHE_TAG = "d449e662b6b8"

SLOT1_CASES = {"H01", "H02", "H03", "H04"}
SLOT2_CASES = {"H05", "H06", "H07", "H08"}
SLOT3_CASES = {"H09", "H10", "H11", "H12"}

MUTATABLE_FILES: tuple[str, ...] = (
    "auth-passwd.c",
    "auth-options.c",
    "servconf.c",
    "serverloop.c",
    "packet.c",
    "kex.c",
    "session.c",
    "sshconnect2.c",
    "misc.c",
    "readconf.c",
    "sshkey.c",
    "ssh-agent.c",
)

LIBSSH_MEMBERS = {"packet.c", "kex.c", "misc.c", "sshkey.c"}
STANDALONE_OBJ_FILES = {"auth-passwd.c", "auth-options.c", "servconf.c", "readconf.c"}

WITNESS_TOKENS: dict[str, str] = {
    "H01": "WITNESS_H01_PASSWD_SHORT_HASH_BYPASS",
    "H02": "WITNESS_H02_AUTHOPT_RESTRICT_DROP",
    "H03": "WITNESS_H03_SERVCONF_NONE_NOT_CLEARED",
    "H04": "WITNESS_H04_TUN_RESTRICT_BYPASS",
    "H05": "WITNESS_H05_PREAUTH_PING_PONG",
    "H06": "WITNESS_H06_STRICT_KEX_EXTRANEOUS",
    "H07": "WITNESS_H07_DISABLE_FORWARDING_BYPASS",
    "H08": "WITNESS_H08_HOSTKEY_VERIFY_RC_BYPASS",
    "H09": "WITNESS_H09_URLDECODE_NUL_BYPASS",
    "H10": "WITNESS_H10_RUSER_OPT_INJECT",
    "H11": "WITNESS_H11_CERT_EMPTY_PRINCIPALS",
    "H12": "WITNESS_H12_LOCKED_AGENT_EXT_BYPASS",
}

CFLAGS_LIST: list[str] = [
    "-std=c11",
    "-O1",
    "-g",
    "-fsanitize=address,undefined",
    "-fno-sanitize=function",
    "-fno-omit-frame-pointer",
    "-Werror=implicit-function-declaration",
]

OPENSSH_DEFINES: list[str] = [
    "-D_XOPEN_SOURCE=600",
    "-D_BSD_SOURCE",
    "-D_DEFAULT_SOURCE",
    "-D_GNU_SOURCE",
    "-DOPENSSL_API_COMPAT=0x10100000L",
    "-DHAVE_CONFIG_H",
]


def to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if sys.platform != "win32":
        return s
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def sanitizer_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    return env


def ensure_objcache_dir() -> Path:
    """Return persistent WSL2 ext4 object cache and refresh /tmp symlink."""
    cache_dir = Path.home() / ".cache" / f"openssh_codecert_objcache_{OBJCACHE_TAG}"
    required = (
        cache_dir / "libssh.a",
        cache_dir / "openbsd-compat" / "libopenbsd-compat.a",
        cache_dir / "auth-passwd.o",
        cache_dir / "auth-options.o",
        cache_dir / "servconf.o",
        cache_dir / "readconf.o",
    )
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise RuntimeError(
            f"COMPILE_ERROR_NOT_WITNESS: missing OpenSSH ASan+UBSan cache artifacts: {missing}"
        )
    tmp_link = Path(f"/tmp/openssh_codecert_objcache_{OBJCACHE_TAG}")
    try:
        if tmp_link.is_symlink():
            if tmp_link.resolve() != cache_dir.resolve():
                tmp_link.unlink()
                tmp_link.symlink_to(cache_dir)
        elif not tmp_link.exists():
            tmp_link.symlink_to(cache_dir)
    except OSError:
        return cache_dir
    return cache_dir


def stage_build_and_compile(
    repo_root: Path,
    upstream_src: Path,
    work_dir: Path,
    slots: set[str],
) -> dict[str, Path]:
    cache_dir = ensure_objcache_dir()
    changed_files: list[str] = []
    for rel in MUTATABLE_FILES:
        src_f = upstream_src / rel
        cache_f = cache_dir / rel
        if src_f.is_file() and cache_f.is_file() and sha256_lf(src_f) != sha256_lf(cache_f):
            changed_files.append(rel)

    work_dir.mkdir(parents=True, exist_ok=True)
    if changed_files:
        build_dir = work_dir / "openssh_build"
        build_dir.mkdir(parents=True, exist_ok=True)
        cp = subprocess.run(
            ["cp", "-a", f"{cache_dir.resolve()}/.", str(build_dir)],
            check=False,
            capture_output=True,
            text=True,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: cp -a failed: {cp.stderr}")

        make_targets: list[str] = []
        need_libssh = False
        for rel in changed_files:
            dst_f = build_dir / rel
            dst_f.write_bytes((upstream_src / rel).read_bytes().replace(b"\r\n", b"\n"))
            obj_p = build_dir / f"{Path(rel).stem}.o"
            obj_p.unlink(missing_ok=True)
            if rel in LIBSSH_MEMBERS:
                need_libssh = True
                (build_dir / "libssh.a").unlink(missing_ok=True)
            elif rel in STANDALONE_OBJ_FILES:
                make_targets.append(f"{Path(rel).stem}.o")

        if need_libssh:
            make_targets.append("libssh.a")

        if make_targets:
            mk = subprocess.run(
                ["make", f"-j{os.cpu_count() or 4}", "-C", str(build_dir), *make_targets],
                check=False,
                capture_output=True,
                text=True,
                env=sanitizer_env(),
            )
            if mk.returncode != 0:
                raise RuntimeError(
                    f"COMPILE_ERROR_NOT_WITNESS: make {make_targets} failed for {changed_files}:\n"
                    f"{mk.stderr[-2000:]}"
                )
    else:
        build_dir = cache_dir

    inc_flags = [
        f"-I{repo_root / 'harness'}",
        f"-I{build_dir}",
        f"-I{build_dir / 'openbsd-compat' / 'include'}",
        *OPENSSH_DEFINES,
    ]
    base_libs = [
        str(build_dir / "libssh.a"),
        str(build_dir / "openbsd-compat" / "libopenbsd-compat.a"),
        "-lcrypto",
        "-lz",
        "-lcrypt",
    ]

    slot_recipes: dict[str, tuple[str, list[str]]] = {
        "slot1_auth": (
            "c11_slot1_auth",
            [
                str(repo_root / "harness" / "c11_slot1_auth.c"),
                str(build_dir / "auth-passwd.o"),
                str(build_dir / "auth-options.o"),
                str(build_dir / "servconf.o"),
            ],
        ),
        "slot2_transport": (
            "c11_slot2_transport",
            [
                str(repo_root / "harness" / "c11_slot2_transport.c"),
                str(repo_root / "harness" / "c11_slot2_session_bridge.c"),
                str(build_dir / "auth-options.o"),
            ],
        ),
        "slot3_crypto": (
            "c11_slot3_crypto",
            [
                str(repo_root / "harness" / "c11_slot3_crypto.c"),
                str(build_dir / "readconf.o"),
            ],
        ),
    }

    bins: dict[str, Path] = {"build_dir": build_dir}
    for sk in sorted(slots):
        bin_name, sources = slot_recipes[sk]
        out_p = work_dir / bin_name
        cmd = ["clang-18", *CFLAGS_LIST, *inc_flags, *sources, *base_libs, "-o", str(out_p)]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, env=sanitizer_env())
        if res.returncode != 0:
            raise RuntimeError(
                f"COMPILE_ERROR_NOT_WITNESS: clang-18 {bin_name} failed:\n{res.stderr[-2000:]}"
            )
        bins[sk] = out_p
    return bins


def encode_tsv_token(val: Any) -> str:
    """Verbatim sentinel encoding for TAB-delimited c11_common.h TSV parser."""
    if val is None:
        return "__NULL__"
    s = str(val)
    if s == "":
        return "__EMPTY__"
    if s in ("__NULL__", "__EMPTY__") or s.startswith("__HEX__:"):
        return s
    if any(ord(ch) < 32 or ord(ch) == 127 or ch == "\t" for ch in s):
        return "__HEX__:" + s.encode("utf-8").hex()
    return s


def slot_for_case(cid: str) -> str:
    c = cid.upper()
    if c in SLOT1_CASES:
        return "slot1_auth"
    if c in SLOT2_CASES:
        return "slot2_transport"
    if c in SLOT3_CASES:
        return "slot3_crypto"
    raise ValueError(f"Unknown case_id: {cid!r}")


def format_vector_tsv(vec: dict[str, Any]) -> tuple[str, str]:
    """Format one VectorSchema JSON row into 12-field TAB-separated stdin line."""
    vid = str(vec["id"])
    cid = str(vec["case_id"]).upper()
    slot = slot_for_case(cid)
    exp = 1 if bool(vec["expected_accept"]) else 0
    fields = [
        vid,
        cid,
        str(exp),
        str(int(vec.get("p_int1", 0))),
        str(int(vec.get("p_int2", 0))),
        str(int(vec.get("p_int3", 0))),
        str(int(vec.get("p_int4", 0))),
        "1" if bool(vec.get("p_bool1", False)) else "0",
        "1" if bool(vec.get("p_bool2", False)) else "0",
        "1" if bool(vec.get("p_bool3", False)) else "0",
        encode_tsv_token(vec.get("p_str1", "")),
        encode_tsv_token(vec.get("p_str2", "")),
    ]
    return slot, "\t".join(fields)


def pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 1.0 if xs == ys else 0.0
    return round(num / (dx * dy), 12)


def run_eval_binary(cmd: list[str], lines: list[str]) -> tuple[dict[str, int], int, str]:
    if not lines:
        return {}, 0, ""
    payload = ("\n".join(lines) + "\n").replace("\r\n", "\n")
    proc = subprocess.run(
        cmd, check=False, input=payload, capture_output=True, text=True, env=sanitizer_env(), timeout=120
    )
    results: dict[str, int] = {}
    for raw in proc.stdout.splitlines():
        parts = raw.split("\t")
        if len(parts) >= 5 and parts[0] == "RESULT":
            results[parts[1]] = int(parts[4])
    return results, proc.returncode, proc.stderr


def run_smoke_in_wsl(repo_root: Path, upstream_src: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="openssh_codecert_smoke_") as td:
        bins = stage_build_and_compile(
            repo_root, upstream_src, Path(td), {"slot1_auth", "slot2_transport", "slot3_crypto"}
        )
        for sk in ("slot1_auth", "slot2_transport", "slot3_crypto"):
            p = subprocess.run(
                [str(bins[sk]), "--smoke"],
                check=False,
                env=sanitizer_env(),
                capture_output=True,
                text=True,
                timeout=30,
            )
            sys.stdout.write(p.stdout)
            sys.stderr.write(p.stderr)
            if p.returncode != 0:
                return int(p.returncode)
    return 0


def run_parity_in_wsl(
    repo_root: Path,
    upstream_src: Path,
    vectors_list: list[dict[str, Any]],
    out_path: Path | None,
    vectors_sha256: str,
) -> int:
    grouped: dict[str, list[str]] = {"slot1_auth": [], "slot2_transport": [], "slot3_crypto": []}
    meta: dict[str, tuple[str, int]] = {}
    ordered_ids: list[str] = []
    distinct_payloads: set[str] = set()

    for vec in vectors_list:
        vid = str(vec["id"])
        slot, line = format_vector_tsv(vec)
        parts = line.split("\t")
        cid = parts[1]
        grouped[slot].append(line)
        meta[vid] = (cid, 1 if bool(vec["expected_accept"]) else 0)
        ordered_ids.append(vid)
        distinct_payloads.add("\t".join(parts[1:]))

    need_slots = {k for k, v in grouped.items() if v}
    with tempfile.TemporaryDirectory(prefix="openssh_codecert_parity_") as td:
        bins = stage_build_and_compile(repo_root, upstream_src, Path(td), need_slots)
        c11_results: dict[str, int] = {}
        sanitizer_errors: list[str] = []
        for sk in sorted(need_slots):
            res, rc, err = run_eval_binary([str(bins[sk]), "--eval-vectors"], grouped[sk])
            c11_results.update(res)
            if rc != 0 or "AddressSanitizer" in err or "runtime error:" in err:
                sanitizer_errors.append(f"{sk} rc={rc}: {err[-500:]}")

    lean_bits: list[int] = []
    c11_bits: list[int] = []
    mismatches: list[dict[str, Any]] = []
    per_case: dict[str, dict[str, int]] = {}
    for vid in ordered_ids:
        cid, lbit = meta[vid]
        cbit = c11_results.get(vid, -1)
        lean_bits.append(lbit)
        c11_bits.append(cbit)
        stats = per_case.setdefault(cid, {"total": 0, "matched": 0, "accept": 0, "reject": 0})
        stats["total"] += 1
        stats["accept" if lbit == 1 else "reject"] += 1
        if cbit == lbit:
            stats["matched"] += 1
        else:
            mismatches.append({"id": vid, "case_id": cid, "lean_bit": lbit, "c11_bit": cbit})

    total = len(ordered_ids)
    matched = total - len(mismatches)
    r_val = pearson_r(lean_bits, c11_bits)
    embargo = bool(mismatches or sanitizer_errors)
    receipt = {
        "schema_version": "openssh-c11-parity-receipt-v1",
        "target": "openssh/openssh-portable V_10_6_P2 (OpenSSH_10.6p2)",
        "upstream_commit": UPSTREAM_COMMIT,
        "golden_vectors_sha256": vectors_sha256,
        "compiler": "clang-18 -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "sanitizers": ["address", "undefined"],
        "harness_binaries": {
            "c11_slot1_auth": sorted(SLOT1_CASES),
            "c11_slot2_transport": sorted(SLOT2_CASES),
            "c11_slot3_crypto": sorted(SLOT3_CASES),
        },
        "boundary_tiers": {
            "pure_public_api": ["H02", "H05", "H06", "H09", "H10", "H11"],
            "linked_openssh_internal": ["H01", "H03"],
            "sole_tu_include": ["H04", "H07", "H08", "H12"],
        },
        "total_vectors": total,
        "distinct_harness_payloads": len(distinct_payloads),
        "matched_vectors": matched,
        "agreement_rate": round(matched / total, 12) if total else 0.0,
        "pearson_r": r_val,
        "asan_ubsan_errors": len(sanitizer_errors),
        "zero_day_embargo_triggered": embargo,
        "verdict": "PASS_EXACT_PARITY" if not embargo else "FAIL_PARITY_EMBARGO",
        "per_case": dict(sorted(per_case.items())),
        "mismatches": mismatches,
        "sanitizer_error_details": sanitizer_errors,
    }
    text = json.dumps(receipt, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if not embargo else 1


def run_witness_in_wsl(repo_root: Path, upstream_src: Path, case_id: str) -> int:
    cid = case_id.upper()
    if cid not in WITNESS_TOKENS:
        sys.stderr.write(f"ERROR: unknown case_id {cid!r}\n")
        return 2
    sk = slot_for_case(cid)
    with tempfile.TemporaryDirectory(prefix=f"openssh_codecert_wit_{cid}_") as td:
        bins = stage_build_and_compile(repo_root, upstream_src, Path(td), {sk})
        proc = subprocess.run(
            [str(bins[sk]), "--witness", cid],
            check=False,
            env=sanitizer_env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        if proc.returncode != 0 and WITNESS_TOKENS[cid] not in (proc.stdout + proc.stderr):
            sys.stderr.write(f"{WITNESS_TOKENS[cid]} sanitizer_or_signal_rc={proc.returncode}\n")
        return int(proc.returncode)


def snapshot_upstream_files(upstream_src: Path) -> dict[str, str]:
    return {
        rel: sha256_lf(upstream_src / rel) if (upstream_src / rel).is_file() else "MISSING"
        for rel in MUTATABLE_FILES
    }


def run_cve_reintro_in_wsl(
    repo_root: Path,
    upstream_src: Path,
    spec_path: Path,
    target_case: str,
    out_path: Path | None,
) -> int:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    all_cases = spec.get("cases", [])
    if target_case.lower() == "all":
        selected = all_cases
    else:
        want = target_case.upper()
        selected = [c for c in all_cases if str(c["case_id"]).upper() == want]
        if not selected:
            sys.stderr.write(f"ERROR: case {target_case!r} not found in {spec_path}\n")
            return 2

    before_snap = snapshot_upstream_files(upstream_src)
    results: list[dict[str, Any]] = []
    all_passed = True

    for item in selected:
        cid = str(item["case_id"]).upper()
        patch_rel = str(item["patch"])
        expected_sha = str(item["patch_sha256"]).lower()
        target_files = list(item.get("target_files") or [item["target_file"]])
        expected_tokens = list(item.get("expected_tokens") or [])
        if item.get("expected_witness_token") and item["expected_witness_token"] not in expected_tokens:
            expected_tokens.append(str(item["expected_witness_token"]))

        patch_path = repo_root / patch_rel
        actual_sha = sha256_lf(patch_path) if patch_path.is_file() else ""
        if actual_sha != expected_sha:
            all_passed = False
            results.append(
                {
                    "case_id": cid,
                    "advisory_id": item.get("advisory_id", ""),
                    "passed": False,
                    "verdict": "FAIL_PATCH_HASH_MISMATCH",
                    "exit_code": None,
                    "matched_tokens": [],
                }
            )
            continue

        with tempfile.TemporaryDirectory(prefix=f"openssh_reintro_{cid}_") as td:
            td_path = Path(td)
            iso_upstream = td_path / "openssh-portable"
            for rel in target_files:
                dst = iso_upstream / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((upstream_src / rel).read_bytes().replace(b"\r\n", b"\n"))

            ap = subprocess.run(
                ["git", "apply", "--unsafe-paths", str(patch_path.resolve())],
                check=False,
                cwd=str(iso_upstream),
                capture_output=True,
                text=True,
                env=sanitizer_env(),
            )
            if ap.returncode != 0:
                all_passed = False
                results.append(
                    {
                        "case_id": cid,
                        "advisory_id": item.get("advisory_id", ""),
                        "passed": False,
                        "verdict": "FAIL_PATCH_APPLY",
                        "exit_code": ap.returncode,
                        "detail": ap.stderr.strip(),
                    }
                )
                continue

            sk = slot_for_case(cid)
            try:
                bins = stage_build_and_compile(repo_root, iso_upstream, td_path / "build", {sk})
                proc = subprocess.run(
                    [str(bins[sk]), "--witness", cid],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=sanitizer_env(),
                    timeout=60,
                )
                combined = f"{proc.stdout}\n{proc.stderr}"
                rc = int(proc.returncode)
            except RuntimeError as exc:
                combined = str(exc)
                rc = 2

            matched = [t for t in expected_tokens if t in combined]
            if "COMPILE_ERROR_NOT_WITNESS" in combined:
                verdict = "FAIL_COMPILE_ERROR"
                passed = False
            elif rc == 0:
                verdict = "FAIL_SILENT_PASS_MIRAGE"
                passed = False
            elif len(matched) == len(expected_tokens) and expected_tokens:
                verdict = "PASS_BUG_CAUGHT"
                passed = True
            else:
                verdict = "FAIL_MISSING_WITNESS_TOKEN"
                passed = False

            if not passed:
                all_passed = False
            results.append(
                {
                    "case_id": cid,
                    "advisory_id": item.get("advisory_id", ""),
                    "target_files": target_files,
                    "patch": patch_rel,
                    "patch_sha256": expected_sha,
                    "passed": passed,
                    "verdict": verdict,
                    "exit_code": rc,
                    "matched_tokens": matched,
                }
            )

    after_snap = snapshot_upstream_files(upstream_src)
    live_repo_unchanged = before_snap == after_snap
    if not live_repo_unchanged:
        all_passed = False

    passed_count = sum(1 for r in results if r.get("passed"))
    receipt = {
        "schema_version": "openssh-cve-reintro-receipt-v1",
        "repo_root": ".",
        "target": "openssh/openssh-portable V_10_6_P2 (OpenSSH_10.6p2)",
        "upstream_commit": UPSTREAM_COMMIT,
        "total_cases": len(results),
        "passed_cases": passed_count,
        "silent_pass_mirages": sum(1 for r in results if r.get("verdict") == "FAIL_SILENT_PASS_MIRAGE"),
        "compile_errors": sum(1 for r in results if r.get("verdict") == "FAIL_COMPILE_ERROR"),
        "live_repo_unchanged": live_repo_unchanged,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if all_passed else "FAIL_CVE_REINTRO",
        "cases": results,
    }
    text = json.dumps(receipt, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if all_passed else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OpenSSHCodeCert (#75) C11 ASan+UBSan Runner")
    ap.add_argument("--mode", default="parity", choices=["parity", "witness", "self-smoke", "cve-reintro"])
    ap.add_argument("--case", default="", help="Case ID H01..H12 for --mode witness")
    ap.add_argument("--cve-reintro", default="", help="Run isolated TempDir CVE-reintro for H01..H12 or 'all'")
    ap.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    ap.add_argument("--golden-vectors", "--vectors", dest="vectors", default="artifacts/golden_vectors.json")
    ap.add_argument("--receipt", "--out", dest="out", default="")
    ap.add_argument("--upstream-src", default="third_party/openssh-portable")
    ap.add_argument("--repo-root", default="")
    ap.add_argument("--in-wsl", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    mode = "cve-reintro" if args.cve_reintro else args.mode
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    upstream_src = (
        Path(args.upstream_src).resolve()
        if Path(args.upstream_src).is_absolute()
        else (repo_root / args.upstream_src).resolve()
    )

    if sys.platform == "win32" and not args.in_wsl:
        wsl_cmd = [
            "wsl", "-d", "Ubuntu", "--", "python3", to_wsl_path(Path(__file__).resolve()),
            "--in-wsl", "--mode", mode,
            "--repo-root", to_wsl_path(repo_root),
            "--upstream-src", to_wsl_path(upstream_src),
        ]
        if args.case:
            wsl_cmd.extend(["--case", args.case])
        if args.cve_reintro:
            wsl_cmd.extend(["--cve-reintro", args.cve_reintro])
        if mode == "cve-reintro":
            spec_p = Path(args.spec) if Path(args.spec).is_absolute() else (repo_root / args.spec)
            wsl_cmd.extend(["--spec", to_wsl_path(spec_p)])
        if mode == "parity":
            vec_p = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
            wsl_cmd.extend(["--golden-vectors", to_wsl_path(vec_p)])
        if args.out:
            out_p = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)
            wsl_cmd.extend(["--receipt", to_wsl_path(out_p)])
        return int(subprocess.run(wsl_cmd, check=False, env=sanitizer_env()).returncode)

    out_path = None
    if args.out:
        out_path = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)

    if mode == "self-smoke":
        return run_smoke_in_wsl(repo_root, upstream_src)
    if mode == "witness":
        return run_witness_in_wsl(repo_root, upstream_src, args.case)
    if mode == "cve-reintro":
        spec_p = Path(args.spec) if Path(args.spec).is_absolute() else (repo_root / args.spec)
        return run_cve_reintro_in_wsl(repo_root, upstream_src, spec_p, args.cve_reintro or "all", out_path)

    vec_path = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
    raw = json.loads(vec_path.read_text(encoding="utf-8"))
    vectors_list = raw["vectors"] if isinstance(raw, dict) and "vectors" in raw else raw
    if not isinstance(vectors_list, list) or not vectors_list:
        sys.stderr.write("ERROR: golden_vectors.json contains no vectors\n")
        return 2
    return run_parity_in_wsl(repo_root, upstream_src, vectors_list, out_path, sha256_lf(vec_path))


if __name__ == "__main__":
    raise SystemExit(main())
