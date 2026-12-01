# Common signature errors

> [简体中文](../ERRORS.md) · English

Read certdiag's **category** first, then the HRESULT.
The same error code can have completely different causes — that is the reason this tool exists.

> Detailed per-error pages are currently in Chinese; this page is the English index.

| HRESULT / symptom | Literal meaning | Common real cause | certdiag category | Details |
|---|---|---|---|---|
| `0x800B0100` `TRUST_E_NOSIGNATURE` | No signature | The file was never signed, **or it is signed in a `.cat` catalog** | `no_signature` / `catalog_only_trust` | [Page](../errors/no-signature.md) |
| `0x800B0109` `CERT_E_UNTRUSTEDROOT` | Root not trusted | Self-signed, enterprise root not deployed, root removed | `untrusted_root` | [Page](../errors/untrusted-root.md) |
| `0x800B010A` `CERT_E_CHAINING` | Chain build failed | Missing intermediate, wrong system time, AIA download failure | `partial_chain` | [Page](../errors/partial-chain.md) |
| `0x800B010C` `CERT_E_REVOKED` | Certificate revoked | Leaked/violating certificate revoked by the CA | `revoked` | [Page](../errors/revoked.md) |
| `0x80096010` `TRUST_E_BAD_DIGEST` | Hash mismatch | File changed, or download/copy corruption | `hash_mismatch` | [Page](../errors/bad-digest.md) |
| `0x80096011` `TRUST_E_MALFORMED_SIGNATURE` | Signature structure rejected | Unusual PE markers, signing-tool bug, undocumented relaxed marker check | `malformed_signature` | [Page](../errors/malformed-signature.md) |
| `0x800B0110` `CERT_E_WRONG_USAGE` | Wrong usage | Code signed with a server/email certificate | `wrong_usage` | [Page](../errors/wrong-usage.md) |
| `0x80092013` `CRYPT_E_REVOCATION_OFFLINE` | Revocation status unavailable | Internal network/proxy/offline; CRL endpoint blocked | `revocation_unreachable` | [Page](../errors/revocation-offline.md) |
| `0x800B010D` `CERT_E_UNTRUSTEDTESTROOT` | Chain ends in a test root | Test/internal CA, root not deployed | `untrusted_root` | [Page](../errors/untrusted-root.md) |
| `0x800B0111` `TRUST_E_EXPLICIT_DISTRUST` | Explicitly distrusted | Certificate is on a distrust list | `revoked` / `untrusted_root` | [Page](../errors/revoked.md) |

## By category

| Category | Description |
|---|---|
| `catalog_only_trust` | [Catalog-only signature](../errors/catalog-only-trust.md) |
| `expired_with_timestamp*` | [Expired certificate with timestamp](../errors/expired-with-timestamp.md) |
| `revocation_unreachable` | [Revocation status unavailable](../errors/revocation-offline.md) |

## Three most common misdiagnoses

| Misdiagnosis | Reality | How to distinguish |
|---|---|---|
| “PowerShell says Valid but WinVerifyTrust returns 0x800B0100; the file is broken” | The signature is in a `.cat` catalog, not embedded in the PE | Check whether the report says `catalog_only_trust` |
| “Revocation lookup failed = certificate invalid” | Usually the network/proxy cannot reach CRL/OCSP | Read `revocation` probe results; `unknown ≠ invalid` |
| “Certificate expired = signature invalid” | A signature with a trusted timestamp can still be valid at signing time | Check `expired_with_timestamp*`; verify with `signtool /t` |

## Related

- [`CONFIDENCE.md`](CONFIDENCE.md): confidence and boundaries per category
- [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md): checks not yet implemented
