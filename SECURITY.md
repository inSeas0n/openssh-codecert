# Security Policy

## Scope

`OpenSSHCodeCert` (`openssh-codecert`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched historical CVEs in
`openssh/openssh-portable` pinned read-only at release tag `V_10_6_P2`
(`OpenSSH_10.6p2`, commit `d449e662b6b8b8cb20e852d8084c269af1c5e8f1`).

All twelve core cases (`H01`-`H12`) and four disjoint Harbor seeds (`S1`-`S4`)
correspond exclusively to publicly disclosed, upstream-remediated OpenSSH
vulnerabilities. This repository contains zero exploit payloads, zero crash/DoS
generators, and zero unpatched zero-day disclosures.

## Reporting Upstream OpenSSH Vulnerabilities

If you discover a new or unpatched security vulnerability in OpenSSH itself,
please report it privately to the upstream OpenSSH developers following the
official OpenSSH Security Policy:

- **Official OpenSSH Security Page:** https://www.openssh.com/security.html
- **Upstream Security Contact:** `openssh@openssh.org`
- **Upstream Repository:** https://github.com/openssh/openssh-portable

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream OpenSSH vulnerability.

## Reporting Issues in This Verification Suite

For bugs in the Lean 4 specifications, proofs, C11 parity harnesses, or audit
scripts in this repository, please contact Jordan D. Endres via
https://jordanendres.com or open an issue on this repository once published.
