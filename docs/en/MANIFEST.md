# Release manifest verification (`verify-manifest`)

> [简体中文](../MANIFEST.md) · English

This is not a replacement for file signatures. It adds the **release-set** layer:

- Authenticode answers: “who signed this file?”
- A manifest answers: “is this file part of the release I intended to ship?”

## 1. What it solves

| Scenario | Authenticode | Manifest |
|---|---|---|
| File was modified | ✅ | ✅ |
| A validly signed **older version** is mixed in | ❌ still valid | ✅ hash/version mismatch |
| Malware signed with a stolen but valid certificate | ❌ still valid | ✅ not in manifest / bad manifest signature |
| A DLL is missing from the release | ❌ every remaining file is fine | ✅ missing |
| An unauthorised exe was added | ❌ unknown | ✅ extra (`--strict-extra` only) |

## 2. Manifest format

```json
{
  "schema_version": 1,
  "product": "myapp",
  "version": "1.2.3",
  "created_at": "2026-11-30T12:00:00Z",
  "publisher": {
    "sha256": "AB12... (optional signer certificate thumbprint)"
  },
  "files": [
    {
      "path": "bin/myapp.exe",
      "size": 123456,
      "sha256": "9f2c... (lower-case 64-char hex)"
    }
  ]
}
```

Rules:

- `schema_version` must be 1
- `path` must be relative; absolute paths, `..`, drive letters, UNC, symlinks and junctions are rejected
- duplicate paths are rejected case-insensitively (Windows semantics)
- `sha256` must be 64 hex characters
- `size` is optional but checked when present
- `publisher.sha256` is optional; when present, every PE's signer certificate must match
- manifest limit: 16 MB, 100,000 files

## 3. Signing with minisign

Phase 1 uses **minisign** (Ed25519, offline, no network):

```bash
minisign -Sm manifest.json                 # creates manifest.json.minisig
minisign -Vm manifest.json -p release.pub  # verify
```

certdiag runs `minisign -Vm ...`; **you must pin the public key yourself**.

```powershell
certdiag verify-manifest .\release\manifest.json `
  --pubkey .\release.pub `
  --root .\release `
  --json manifest-report.json
```

## 4. Options

| Option | Meaning |
|---|---|
| `--root` | File root; defaults to the manifest directory |
| `--pubkey` | minisign public key; required unless `--unsigned` |
| `--signature` | Signature file; defaults to `<manifest>.minisig` |
| `--minisign` | Path to the minisign executable |
| `--unsigned` | Skip manifest signature; hash-only; exit code 2 |
| `--hash-only` | Skip Authenticode diagnosis; hash checks only |
| `--strict-extra` | Extra files fail (default: warning only) |
| `--require-valid-signature` | Every PE in the manifest must be Authenticode `valid` |
| `--ignore` | Glob ignored when scanning for extra files (repeatable) |
| `--offline` / `--no-probe` / `--revoke` / `--catalog` / `--timestamp` / `--tsa-revoke` | Passed to per-file diagnosis |

`--only`, `--fail-on`, `--min-confidence`, `--limit` and `--sarif` are intentionally not supported
in Phase 1.

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | manifest signature verified and all files match |
| 1 | hash/missing/signer mismatch, bad manifest signature, strict-extra failure, or required signature not valid |
| 2 | manifest unsigned (`--unsigned`) or signature file missing — unauthenticated, not “invalid” |
| 3 | usage error, bad manifest/path, minisign unavailable |

## 6. What causes a “denial”

### Exit 1 (confirmed failure)

1. **Manifest signature verification failed**: wrong key or modified manifest
2. **Missing file**
3. **Size or SHA256 mismatch**
4. **Signer certificate thumbprint does not match `publisher.sha256`** (or no signer)
5. **`--strict-extra`** and extra files exist
6. **`--require-valid-signature`** and a PE is not `valid`

### Exit 2 (unauthenticated, not “broken”)

1. **Manifest unsigned** (`--unsigned`)
2. **Signature file missing** (no `--signature`, default `.minisig` absent)

### Exit 3 (tool/input error)

1. Invalid manifest JSON/schema/path
2. Public key missing
3. minisign not installed
4. `--hash-only` combined with options that require signatures

## 7. Can a normal file be denied?

**Yes — but usually because the manifest/release process is stale, not because the tool decided the
file is malicious.**

| Situation | Result | Misjudgement? |
|---|---|---|
| Rebuilt without regenerating the manifest | hash mismatch | No; the manifest is stale |
| Signed after packaging (signing changes bytes) | hash mismatch | No; wrong order |
| Wrong architecture/version of the manifest | hash mismatch | No; configuration error |
| Certificate rotation, `publisher.sha256` not updated | signer mismatch | **Process false alarm**; update the pin |
| PDB/docs in the release with `--strict-extra` | extra failure | No; policy is too strict or needs `--ignore` |
| Manifest unsigned but files match | exit 2 | Not “broken”; unauthenticated |
| `--require-valid-signature` while offline/unknown | failure | Policy choice, not evidence of tampering |
| File modified/quarantined by AV | hash mismatch | Bytes really changed; re-acquire |

Key distinctions:

- `hash mismatch` is deterministic: the bytes differ.
- `signer mismatch` can be a legitimate certificate rotation.
- `unsigned` / `missing signature` are **unknown**, not invalid.
- `extra` is a warning by default; `--strict-extra` is an explicit choice.

## 8. Can it flag safe software?

| Risk | Explanation | Mitigation |
|---|---|---|
| Stale manifest | Safe binary rebuilt/signed but manifest not regenerated | Generate the manifest as the final build step |
| Certificate rotation | Signer thumbprint changes; pinned value is old | Update `publisher.sha256` at release time |
| PDB/docs counted as extra | Warning by default; only strict fails | Use `--ignore`, or do not use strict |
| Old manifest replay | An old release still “matches” | Caller pins version/hash; expiry is future work |
| Replaced minisign binary | Verifier trust weakens | Pin the minisign path/hash in CI |
| TOCTOU | File changes between hash and diagnosis | Acceptable for release verification; high-security cases need handle locking |

## 9. Relationship to existing features

```text
certdiag <file>                 single file: is the signature trusted by Windows?
certdiag <dir>                  batch: per-file attribution
certdiag verify-manifest ...    release set: is this the intended set of files?
```

The manifest command calls `diagnose_one()` internally, so each file keeps the existing
`category` / `verdict` / `confidence` / `evidence`; the manifest layer adds
`match / missing / hash_mismatch / signer_mismatch / extra`.

## 10. Phase 1 limits

- No SARIF
- No Web UI upload
- No cosign / GPG / `SHA256SUMS` adapter
- No manifest version/expiry/replay protection
- No native Linux support (`--hash-only` works cross-platform; Authenticode diagnosis remains Windows-only)

## 11. Could existing functionality mark a safe file invalid?

certdiag's design rules are:

- When uncertain → `unknown`, not `invalid`
- Windows says Valid + S_OK → do not override
- Network/offline/revocation unreachable → `unknown`, not invalid
- Corrupt/non-PE → `unknown`, not invalid

`invalid` mainly comes from:

| Category | When |
|---|---|
| `hash_mismatch` | Bytes really differ from the signature |
| `untrusted_root` | Root really is absent from this machine's trust store |
| `partial_chain` | Intermediate really is missing |
| `expired` | Certificate really is expired and no usable timestamp exists |
| `revoked` | Revocation status really says revoked |
| `catalog_hash_mismatch` | The `.cat` signature really does not match |
| `wrong_usage` / `key_usage` | The certificate EKU really does not allow code signing |

Residual false-invalid risks (tracked in `KNOWN_ISSUES`):

- Wrong system clock → possible `expired`
- Enterprise root not deployed → machine-local `untrusted_root`
- Timestamp exists but was not collected → possible `expired` (residual risk)
- Certificate rotation / intermediate CA changes → trust store needs updating
- Full catalog semantics not covered → risk is more often a false **valid**, not a false invalid
