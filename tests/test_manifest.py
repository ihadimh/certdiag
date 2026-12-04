# -*- coding: utf-8 -*-
"""verify-manifest：schema/路径/哈希/签名状态/退出码。"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from certdiag import manifest_cli
from certdiag.manifest import ManifestError, load_manifest, resolve_member


def _write(path: Path, data: bytes = b"MZ" + b"\0" * 64) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _manifest(root: Path, files: list[tuple[str, bytes]], *, publisher: str | None = None):
    rows = []
    for name, data in files:
        p = root / name
        if not p.exists():
            _write(p, data)
        rows.append({"path": name, "size": p.stat().st_size,
                     "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    data = {"schema_version": 1, "product": "demo", "version": "1.0", "files": rows}
    if publisher:
        data["publisher"] = {"sha256": publisher}
    m = root / "manifest.json"
    m.write_text(json.dumps(data), encoding="utf-8")
    return m


class TestManifestSchema(unittest.TestCase):
    def test_valid(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ")])
            loaded = load_manifest(m)
            self.assertEqual(loaded.product, "demo")
            self.assertEqual(loaded.files[0].path, "a.exe")

    def test_duplicate_case_insensitive(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = root / "manifest.json"
            sha = "a" * 64
            m.write_text(json.dumps({"schema_version": 1, "files": [
                {"path": "A.exe", "sha256": sha},
                {"path": "a.exe", "sha256": sha},
            ]}), encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(m)

    def test_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = root / "manifest.json"
            m.write_text(json.dumps({"schema_version": 1, "files": [
                {"path": "../x.exe", "sha256": "a" * 64},
            ]}), encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(m)

    def test_bad_sha(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "manifest.json"
            m.write_text(json.dumps({"schema_version": 1, "files": [
                {"path": "a.exe", "sha256": "xyz"},
            ]}), encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(m)

    def test_resolve_member_escape(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ManifestError):
                resolve_member(d, "../x")


class TestManifestCli(unittest.TestCase):
    def _run(self, *args: str) -> int:
        return manifest_cli.main(list(args))

    def test_unsigned_hash_only_exit_two(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only"), 2)

    def test_hash_mismatch_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            _write(root / "a.exe", b"MZ" + b"\0" * 9)
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only"), 1)

    def test_missing_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            (root / "a.exe").unlink()
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only"), 1)

    def test_extra_strict_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            _write(root / "extra.txt", b"x")
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only", "--strict-extra"), 1)
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only"), 2)

    def test_verified_signature_exit_zero(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            pub = root / "release.pub"
            pub.write_text("untrusted comment: pub\n", encoding="utf-8")
            with mock.patch.object(manifest_cli, "verify_minisign",
                                   return_value={"status": "verified", "detail": "ok"}):
                self.assertEqual(self._run(str(m), "--pubkey", str(pub), "--hash-only"), 0)

    def test_failed_signature_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            pub = root / "release.pub"
            pub.write_text("untrusted comment: pub\n", encoding="utf-8")
            with mock.patch.object(manifest_cli, "verify_minisign",
                                   return_value={"status": "failed", "detail": "bad"}):
                self.assertEqual(self._run(str(m), "--pubkey", str(pub), "--hash-only"), 1)

    def test_json_report_shape(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            out = root / "report.json"
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only",
                                       "--json", str(out)), 2)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["kind"], "manifest_verification")
            self.assertEqual(data["summary"]["matched"], 1)
            self.assertEqual(data["signature"]["status"], "unsigned")

    def test_require_valid_with_hash_only_is_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            self.assertEqual(self._run(str(m), "--unsigned", "--hash-only",
                                       "--require-valid-signature"), 3)


class TestMinisignAdapter(unittest.TestCase):
    def test_missing_executable(self):
        from certdiag.manifest import verify_minisign
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"; p.write_text("{}", encoding="utf-8")
            sig = Path(d) / "m.json.minisig"; sig.write_text("x", encoding="utf-8")
            key = Path(d) / "k.pub"; key.write_text("k", encoding="utf-8")
            with mock.patch("certdiag.manifest.shutil.which", return_value=None):
                r = verify_minisign(p, sig, key)
            self.assertEqual(r["status"], "unavailable")

    def test_verified_by_exit_code(self):
        from certdiag.manifest import verify_minisign
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"; p.write_text("{}", encoding="utf-8")
            sig = Path(d) / "m.json.minisig"; sig.write_text("x", encoding="utf-8")
            key = Path(d) / "k.pub"; key.write_text("k", encoding="utf-8")
            proc = mock.Mock(returncode=0, stdout="Signature and comment signature verified\n", stderr="")
            exe = str(Path(tempfile.gettempdir()) / "minisign.exe")
            with mock.patch("certdiag.manifest.shutil.which", return_value=exe), \
                 mock.patch("certdiag.manifest.subprocess.run", return_value=proc):
                r = verify_minisign(p, sig, key)
            self.assertEqual(r["status"], "verified")


class TestMinisignSecurity(unittest.TestCase):
    def test_cwd_minisign_is_not_used(self):
        import os
        from certdiag import manifest as M
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            try:
                os.chdir(d)
                Path(d, "minisign.exe").write_bytes(b"")
                with mock.patch.dict(os.environ, {"PATH": ""}, clear=False):
                    self.assertIsNone(M._find_minisign())
            finally:
                os.chdir(old)

    def test_missing_signature_with_pubkey_is_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m = _manifest(root, [("a.exe", b"MZ" + b"\0" * 8)])
            pub = root / "release.pub"
            pub.write_text("untrusted comment: pub\n", encoding="utf-8")
            self.assertEqual(manifest_cli.main([str(m), "--pubkey", str(pub), "--hash-only"]), 1)
