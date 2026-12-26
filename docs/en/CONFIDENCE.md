# Confidence and boundaries

> [简体中文](../CONFIDENCE.md) · English

This table answers one question: **what can you actually do with the conclusion in the report?**

The three-valued verdict (`valid` / `invalid` / `unknown`) describes the file state.
Confidence only describes whether the evidence is sufficient; it does not describe whether the file
is good or bad. **`medium` is not `high` and must not be used as an automatic block/allow signal.**

## Category reference

| Category | Confidence | What it proves | What it does **not** prove | When to re-check |
|---|---|---|---|---|
| `valid_revocation_checked_ok` | high | Signature, chain and revocation were checked and passed | — | — |
| `valid` | high | Windows says valid and evidence agrees | Whether revocation was actually checked (see `revocation`) | — |
| `valid_offline` | medium | Chain and validity period are valid | **Revocation was not checked at all** | Re-run online, or read `not_checked` |
| `catalog_only_trust` | high | Hash matches, `.cat` signature is valid, membership passes, signer EKU and Microsoft root allowlist pass | Driver-install publisher trust | `signtool verify /pa` |
| `catalog_signed` | high | Embedded signature is valid and catalog membership/signer/root checks pass | Same as above | `signtool verify /pa` |
| `expired_with_timestamp_signature_ok` | **medium** by default; **high** with `--tsa-revoke` | Token signature + `messageImprint` binding + TSA chain/EKU; TSA revocation only with `--tsa-revoke` | TSA revocation unless `--tsa-revoke` | `signtool verify /pa /t` |
| `expired_with_timestamp` | **medium** | File has a timestamp; Windows may use it to consider the signature valid | Token was not verified | `signtool verify /pa /t` |
| `timestamp_binding_mismatch` | **low** | Token signature is valid, but `messageImprint` does not match the file signature | Whether the token was replaced or corrupted | Re-acquire the file; `signtool /t` |
| `catalog_unverified` | unknown | A `.cat` was found but its signature could not be verified | Whether the catalog is trusted | Change permissions/environment and retry |
| `catalog_member_unverified` | **medium** | `.cat` signature is valid but `WINTRUST_CATALOG_INFO` membership failed | Whether the file is covered | `signtool verify /pa <cat>` |
| `catalog_signer_unverified` | **medium** | Membership passed but signer lacks system-component/trust-list EKU | Whether signer is a system publisher | Verify signer / enterprise policy |
| `catalog_root_unverified` | **medium** | Membership/signer passed but root is not in the Microsoft allowlist | Enterprise/custom catalog | Verify root / use organization policy |
| `revoked` | high | Certificate is revoked (strong negative) | — | — |
| `hash_mismatch` | high | File content does not match the signature | Whether it was tampered with or corrupted in transit | Compare with the official hash |
| `untrusted_root` | high | Root is not in the local trust store | Whether enterprise policy trusts it explicitly | Deploy the root and retry |
| `partial_chain` | high | Intermediate certificate is missing; chain is incomplete | Whether the certificate itself is valid | Install the intermediate |
| `key_usage` | high | Certificate usage does not include code signing | — | — |
| `expired` | high | Certificate is outside its validity period and no usable timestamp | — | Check the system clock |
| `wrong_usage` | medium | EKU does not match the operation | Whether another usable signature exists | `signtool verify /pa /v` |
| `malformed_signature` | medium | WinVerifyTrust rejected the signature structure | Whether it was tampered with (could be an undocumented PE marker check) | `signtool verify /pa /v` |
| `unexplained_hresult` | low | Only an unmapped HRESULT | Any root cause | File an issue with `--json` |
| `revocation_unverified` / `revocation_unreachable` | medium | Reachability probe failed / no conclusion | Whether the certificate is revoked | Change network or proxy and retry |
| `revocation_not_checked` | medium | Explicit offline mode; not checked | Same as above | Remove `--offline` |
| `catalog_covers_embedded_invalid` | **low** | Embedded signature is invalid but catalog covers the file | Which side to trust | Manual review; do not auto-allow |
| `no_signature` | medium | No embedded signature and no catalog coverage | Whether the file is trustworthy | Check the source |
| `not_pe_file` / `corrupt_pe` | medium | Extension does not match content / PE structure is incomplete | Whether the original file is healthy | Re-acquire the file |
| `collect_failed` | low | File could not be read | Any signature information | Fix locking/permissions and retry |
| `not_applicable` | medium | This file type has no Authenticode concept | — | — |
| `unknown` | low | Insufficient information | Any conclusion | File an issue with the report |

> Full category list: [`rules.json`](../rules.json). Unimplemented checks: [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md).

## Gating advice

| Goal | Recommended flags | Notes |
|---|---|---|
| Block only confirmed invalid | `--fail-on invalid` | Default; `unknown` does not fail the pipeline |
| Block “cannot determine” too | `--fail-on unknown --strict` | Evidence gaps become `unknown` |
| Final release gate | **Do not use this tool alone** | Full catalog/install-context semantics still need `signtool verify /pa /t`; use `--tsa-revoke` for TSA revocation |
| Require high confidence | `--min-confidence high` | medium/low also produce exit code 2 (does not change the verdict) |

**Hard rule**: `medium` and `unknown` may trigger “manual review” or “alert”, never “automatic allow”.
