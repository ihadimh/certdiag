<p align="center">
  <img src="docs/icon-256.png" width="96" alt="certdiag">
</p>

<h1 align="center">certdiag</h1>

<p align="center">
  Windows code-signing and certificate-chain diagnostics · read-only · zero dependencies
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English overview</b>
</p>

<p align="center">
  <a href="https://github.com/ihadimh/certdiag/actions/workflows/test.yml"><img src="https://github.com/ihadimh/certdiag/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="python">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="license"></a>
</p>

> Turn “why does Windows say this signature is invalid?” from guesswork into evidence-based triage.

**In one sentence**: give it a file, and it returns `valid / invalid / unknown` plus a one-line root cause, concrete advice, and the full evidence chain.

**Read-only by design**: it does not install roots, change the trust store, or bypass signature checks. See [SECURITY.md](SECURITY.md).

![UI](docs/images/ui-result.png)

*▲ GUI: drop a file in, get the category, confidence, and evidence.*

## 30-second overview

| You want to… | certdiag gives you… |
|---|---|
| Explain one failed signature | `valid / invalid / unknown` + root cause + advice + evidence |
| Scan a folder | batch triage, summary, `--json` / `--sarif` |
| Verify a release set | `verify-manifest`: minisign-signed manifest + per-file SHA256 + existing attribution |
| Gate CI | exit codes 0/1/2/3; `--fail-on`, `--strict`, `--min-confidence` |

**What it does not do**: prove that software is safe or vulnerability-free; modify the trust store; bypass
signature validation. On non-Windows it cannot run Authenticode diagnostics (but
`verify-manifest --hash-only` can verify a manifest on Linux).

**Read the verdict correctly**:

- `valid` = the signature check found no problem. It does **not** mean “the software is safe”.
- `unknown` = we could not determine it. It does **not** mean “the file is broken”.
- `invalid` = the signature does not hold **on this machine, at this time, with this trust store**.
  It does **not** automatically mean “malware”.

## What problem it solves

When Windows rejects a signature, it usually says something unhelpful:

```text
The digital signature of the object could not be verified.
```

You cannot tell whether:

- the file was modified,
- the root certificate is missing,
- the certificate expired,
- the timestamp is missing or invalid,
- or the machine simply cannot reach the CRL/OCSP endpoint.

The last case is the most confusing: the certificate is fine, the revocation endpoint is
blocked, and Windows reports an error that looks like a broken signature.

certdiag lays out the signature status, chain, revocation reachability, catalog coverage,
timestamp binding, and PE structure — then produces a root cause, advice, and a confidence level.

## Why it is different

| Design | What it means |
|---|---|
| Three-valued verdict | `unknown` is a first-class result; “not checked” never becomes “invalid” |
| Two data sources | PowerShell `Get-AuthenticodeSignature` (catalog fallback) + `WinVerifyTrust` HRESULT |
| Catalog detection | Distinguishes embedded signatures from catalog-only trust; validates `.cat` signature, catalog membership, signer EKU and known Microsoft roots |
| Revocation modes | `off / cache / auto / online` are explicit; unchecked is reported as unchecked |
| PE structure checks | Section VA / SizeOfImage contradictions become `suspect_pe_structure`, not “bad signature” |
| Timestamp binding | Parses TSTInfo `messageImprint`, checks TSA EKU and builds the chain at `genTime`; `--tsa-revoke` also checks TSA revocation |
| Multi-signature | Walks all certificate-table entries and SignerInfos, including nested signatures, and reports `signatures[]` |
| Release manifests | Verifies a minisign-signed manifest and every file hash, then reuses per-file attribution |

Timestamp details: binding + TSA chain/EKU are verified. TSA revocation is **optional** (`--tsa-revoke`); without it the confidence remains **medium**, with it a passed TSA revocation check can reach **high**.

## Quick start

### Portable (no Python install)

Download the [latest portable build](https://github.com/ihadimh/certdiag/releases/latest)
(~12 MB, includes a Python runtime). Unzip and double-click.

Verify the download with the `SHA256SUMS.txt` on the same release page; releases also include
Sigstore `.sigstore.json` bundles. See [docs/RELEASE_SIGNING.md](docs/RELEASE_SIGNING.md).

### From PyPI

```bash
pip install certdiag
certdiag C:\Windows\System32\cmd.exe
```

### From source

```powershell
git clone https://github.com/ihadimh/certdiag.git
cd certdiag
python -m certdiag C:\Windows\System32\cmd.exe
python -m certdiag --ui
python verify.py
```

Requirements: Windows 10/11, PowerShell (built in), Python 3.10+; no third-party Python packages.

### CLI

```powershell
# single file
python -m certdiag .\app.exe

# batch, JSON, fail only on confirmed invalid
python -m certdiag .\dist --fail-on invalid --json report.json

# CI gate: unknown also fails
python -m certdiag .\dist --strict --fail-on unknown

# structured output for code scanning
python -m certdiag .\dist --sarif certdiag.sarif
```

## Verify a release manifest

A valid Authenticode signature proves “some trusted certificate signed this file”. It does **not**
prove “this file belongs to this release”. `verify-manifest` adds that layer:

```powershell
certdiag verify-manifest .\release\manifest.json `
  --pubkey .\release.pub `
  --root .\release `
  --json manifest-report.json
```

It checks:

1. the manifest's **minisign** signature against a pinned public key,
2. every file's `size` / `SHA256`,
3. each file through the existing Authenticode attribution,
4. missing / extra / signer-mismatch cases.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | manifest signature verified and all files match |
| 1 | hash/missing/signer mismatch, bad manifest signature, or strict-extra failure |
| 2 | manifest unsigned (`--unsigned`) or signature file missing — unauthenticated, not “invalid” |
| 3 | usage error, bad manifest/path, minisign unavailable |

Manifest format, threat model, and false-positive boundaries: [docs/MANIFEST.md](docs/MANIFEST.md).

## Exit codes (single-file / batch)

| Code | Meaning |
|---|---|
| 0 | no confirmed invalid file |
| 1 | at least one confirmed invalid file |
| 2 | no invalid, but `--fail-on unknown` and at least one unknown |
| 3 | runtime error: path missing, no files, collection failure |

`--min-confidence high` can turn a medium/low `valid` into exit code 2.

## Limits and non-goals

- Does not prove software safety or absence of vulnerabilities.
- Does not detect API-layer bypasses (e.g. CVE-2013-3900 appended data); it reports evidence, not a
  cryptographic re-implementation.
- Does not perform a full `WINTRUST_CATALOG_INFO` member validation; catalog coverage relies on
  Windows' own result.
- TSA revocation is not checked yet.
- Batch scanning is serial today.
- Non-Windows: import and `--version` work, but Authenticode diagnostics return exit code 3.

See [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md) and [docs/CAPABILITIES.md](docs/CAPABILITIES.md).

## Documentation

Selected high-value docs now have English translations; the rest are currently in Chinese.

- [Capabilities and limits](docs/en/CAPABILITIES.md)
- [Confidence and boundaries](docs/en/CONFIDENCE.md)
- [English docs index](docs/en/README.md)
- [Known issues](docs/KNOWN_ISSUES.md)
- [Error catalog](docs/en/ERRORS.md)
- [Manifest verification](docs/en/MANIFEST.md)
- [GitHub Action](docs/GITHUB_ACTION.md)
- [Release signing](docs/RELEASE_SIGNING.md)
- [Benchmark corpus](docs/BENCHMARK.md)
- [Roadmap](docs/ROADMAP.md)

## License

MIT. See [LICENSE](LICENSE).
