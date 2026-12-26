# Capabilities and limits

> [简体中文](../CAPABILITIES.md) · English

This document has one purpose: **let you know where the tool can be wrong before you rely on it.**

Positioning: it turns Windows' judgement about a file's signature into an evidence chain you can read.
It does **not** prove that a file is safe, **does not** fix anything, and **does not** replace the
publisher's published hash.

---

## 0. One product rule

**Only conclude what can be guaranteed; do not judge what cannot be guaranteed.**

In `--strict` mode, any evidence gap that affects the conclusion downgrades the verdict to `unknown`.
The default mode is more troubleshooting-friendly (an unreachable revocation endpoint is reported as
“not checked”, not “invalid”), because false alarms are annoying during diagnosis —
but **use `--strict` when a decision depends on the result**.

## 1. What it can do

| Capability | Behaviour | How to verify it really did it |
|---|---|---|
| Distinguish signature forms | Embedded / catalog / neither | Run it on `cmd.exe`; expect `catalog_only_trust` |
| Return exact error codes | Calls `WinVerifyTrust` and reports the HRESULT | A hex code such as `0x800B0100` appears |
| Separate “bad certificate” from “network down” | Probes CRL/OCSP reachability and reads chain flags | Compare default vs `--no-probe` |
| Check the catalog | After finding a `.cat`, checks its signature, `WINTRUST_CATALOG_INFO` membership, signer system-component/trust-list EKU and a Microsoft root thumbprint allowlist | “Catalog signature status”, “Catalog member check”, “Catalog root” in the report |
| Timestamp token + binding + TSA chain | Verifies token signature, parses TSTInfo `messageImprint`, checks TSA EKU and builds the chain at `genTime`; `--tsa-revoke` adds online TSA revocation | “Timestamp binding: passed”, “TSA chain/EKU: passed”, “TSA revocation: checked” |
| Revocation modes | `off/cache/auto/online`; `auto` probes first | `--revoke=auto` report line |
| Detect broken files | MZ/PE headers, certificate table bounds, trailing data | Truncated sample → `corrupt_pe`; appended data → extra evidence |
| System verdict first | If Windows says Valid + S_OK, do not override it with our own chain build | 600 system DLLs all valid, no false `invalid` |
| Policy reminders | Driver `/kp` hint; execution policy listed as unchecked | “Kernel signing policy (not executed)” |
| Release manifests | `verify-manifest`: minisign signature + per-file SHA256 + existing attribution; `--unsigned` exits 2 | `certdiag verify-manifest ...` report |
| Batch and pipelines | Directory scan, NDJSON, stable JSON schema, exit codes | `--json` top-level keys are stable |
| Expose conflicting signals | `evidence`, `conflicts`, `not_checked`, `confidence_basis` | Construct Valid + non-zero HRESULT: `conflicts` non-empty, confidence low |
| Derive confidence from evidence | Conflict → low; collection failure → at most medium; otherwise the rule's level (never upgraded) | `tests/test_evidence.py` |

## 2. What it cannot do

| Cannot | Why | Alternative |
|---|---|---|
| Prove a program is safe or vulnerability-free | A signature only says who published it and whether it changed | Sandbox, code audit, publisher hash |
| Detect API-layer bypasses | It reports Windows' conclusion; if Windows is bypassed, it cannot see it | Independent hash, `signtool verify /pa /v` |
| Independently perform cryptographic verification | ASN.1/PKCS#7 parsing is delegated to Windows | Use osslsigncode etc. if you need an independent implementation |
| Verify TSA revocation by default | Chain is built with `NoCheck` unless `--tsa-revoke` is given | `--tsa-revoke` or `signtool verify /pa /t` |
| Fix, isolate, delete | Read-only design | Manual handling |
| Network forensics | Only checks CRL/OCSP reachability | Packet capture, proxy logs |
| Diagnose on non-Windows | Collection layer needs WinVerifyTrust / PowerShell; import and `--version` work, diagnostics return 3 | Windows machine / VM |
| Cover every file type | Deep analysis only for PE; scripts/MSI get coarse status | Platform-specific tools |

## 3. When it is accurate

| Scenario | Category | Confidence | Notes |
|---|---|---|---|
| Normal embedded signature, complete chain, not expired | `valid_revocation_unchecked` (default) or `checked_ok` | medium / high | Default does not check revocation |
| Content changed after signing | `hresult:TRUST_E_BAD_DIGEST` / `invalid` | high | Most reliable class |
| System component (catalog) | `catalog_only_trust` | high | `.cat` signature + member + signer EKU + Microsoft root allowlist pass |
| Certificate expired, timestamp binding + TSA chain pass | `expired_with_timestamp_signature_ok` | medium by default; high with `--tsa-revoke` and passed TSA revocation | TSA revocation optional |
| Genuinely unsigned | `no_signature` | high | Not the same as tampered |
| Truncated / broken header | `corrupt_pe` / `not_pe_file` | medium | Re-download first |
| Revocation status actually retrieved | `valid_revocation_checked_ok` / `revoked` | high | Requires `--revoke≠off` |

## 4. When it is inaccurate (known, not accidental)

| Situation | What goes wrong | Severity |
|---|---|---|
| Intermediate CA expired | Narrated as “signer certificate expired” | medium |
| Certificate “not yet valid” (clock ahead) | Falls into the “expired” branch | medium |
| File has both embedded signature and catalog | Two evidence sets may answer different questions; source not labelled | medium-high |
| `--revoke=cache` miss | Reports “not checked”, not “passed” | low (wording is explicit) |
| Timestamp | Binding and TSA chain/EKU verified; TSA revocation checked only with `--tsa-revoke` | medium by default |
| Real revoked sample | The `revoked` branch has never been triggered by real data | medium |
| Enterprise proxy / PAC | Only explicit HTTP/HTTPS proxies; PAC is not evaluated | medium |
| Non-Windows-11 | Only validated on build 22621 | medium |
| Slow network + `--revoke=online` | Revocation recheck is bounded by `--revoke-timeout`; catalog member checks are also timed | medium |
| Driver-install failures (`0x800F0242` / `0xE0000243`) | These happen during catalog member validation in an install context; the tool only validates the `.cat` itself | high (operations) |
| Valid signature misreported as `TRUST_E_MALFORMED_SIGNATURE` | Classified as `malformed_signature` / unknown, not valid; the tool cannot decide truth | medium |
| Cross-root with timestamp EKU only | Classified as `wrong_usage` / invalid; does not identify which certificate has the wrong EKU | medium |

Full list: [KNOWN_ISSUES.md](../KNOWN_ISSUES.md).

## 5. When the tool itself is safe

- **Read-only**: does not install certificates, edit the registry, add allowlists, or bypass validation
- **No side effects beyond network**: does not upload files, does not write system directories
- **Limited network scope**: only CRL/OCSP addresses named in the certificate; private/loopback addresses are **not probed by default**
- **No redirect following**: avoids 302 redirects into internal networks
- **UI binds only to `127.0.0.1`** and checks `Host` and `Origin`
- **Portable build**: the build verifies the runtime `python.exe` signature with this project's own WinVerifyTrust
- **Verifiable release**: releases include `SHA256SUMS.txt`

## 6. When you should be careful

| Scenario | Risk | Advice |
|---|---|---|
| Scanning untrusted files | It parses malicious PE input; ASN.1 parsing is done by Windows but still untrusted | Use `--offline --no-probe` in a VM |
| Batch scanning unknown files on a sensitive network | It makes outbound requests (private addresses blocked) | `--offline`, or review probe targets first |
| Using `--ui` | A malicious local web page might trigger scans (Host/Origin checks, but no token) | Close it when done; do not browse untrusted sites with it open |
| Treating `valid` as a release gate | It only covers the signature item | Add `--require-signature` and a hash comparison |
| Downloading binaries from unofficial sources | May be replaced | Download only from Releases and check `SHA256SUMS.txt` |
| `--revoke=online` on an isolated machine | Waits for timeouts | Use `--offline` or `off` |

## 7. Evidence strength levels

| Level | What kind of conclusion | How to treat it |
|---|---|---|
| A | Exact HRESULT (hash mismatch, explicit distrust, revoked) | Can be trusted directly |
| B | Chain and signature pass (including catalog Valid) | Depends on the system trust store; if the store is modified, the conclusion fails |
| C | Timestamp binding + TSA chain pass | Only TSA revocation missing; still level C |
| D | `unchecked` / `unknown` / unreachable | **Only “not found”**; neither “bad” nor “good” |

## 8. Recommended triage flow

```text
1. Is the file broken? (corrupt_pe / not_pe_file)
      -> re-download first; do not discuss signatures yet
2. Is there an exact error code? (hresult:*)
      -> level A evidence; act on the code
3. Is it catalog-signed? (catalog_only_trust)
      -> normal, but confirm the .cat status is Valid
4. Only “not checked / uncertain”?
      -> retry with --revoke=auto; if still uncertain, change network or verify offline
5. Still no conclusion?
      -> cross-check with signtool verify /pa /v or the publisher's hash
```

## 9. Evidence status

Which conclusions were validated with real samples and which are only synthetic inputs:
see “Evidence boundaries” in [MAINTAINING.md](../MAINTAINING.md).
**Update that section when the code changes** — this document is only as valuable as its honesty
about what has actually been verified.
