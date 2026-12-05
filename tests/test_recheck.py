# -*- coding: utf-8 -*-
"""吊销复查的 WinVerifyTrust 结果必须回写，不能被第一次的 S_OK 覆盖。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock


class TestRevocationRecheck(unittest.TestCase):
    def test_second_wv_result_is_reported(self):
        from certdiag.cli import diagnose_one

        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.exe"
            f.write_bytes(b"MZ" + b"\0" * 0x80)
            base = {
                "path": str(f), "exists": True, "size": f.stat().st_size,
                "sha256": "0" * 64, "status": "Valid", "status_message": "ok",
                "signer": {"subject": "CN=Test"}, "signer_expired": False,
                "chain": {"chain_status": [], "elements": [{"subject": "CN=Test"}]},
                "crl_ocsp_urls": [], "error": None,
            }
            second = dict(base)
            wv1 = {"hresult": 0, "name": "S_OK", "desc": "签名有效"}
            wv2 = {"hresult": 0x80092013, "name": "CRYPT_E_REVOCATION_OFFLINE",
                   "desc": "吊销状态无法获取"}
            with mock.patch("certdiag.cli.collect", side_effect=[base, second]), \
                 mock.patch("certdiag.cli.wv_verify", return_value=wv1), \
                 mock.patch("certdiag.cli.wv_verify_timed", return_value=wv2), \
                 mock.patch("certdiag.cli.find_catalog", return_value={"found": False}), \
                 mock.patch("certdiag.cli.probe_all", return_value=[]):
                rep = diagnose_one(f, offline=False, no_probe=True, timeout=5,
                                   revoke_mode="online", revoke_timeout=5)
            self.assertEqual(rep["signature"]["hresult"], 0x80092013)
            self.assertEqual(rep["diagnosis"]["category"], "revocation_unreachable")


class TestRevocationRecheckTimeout(unittest.TestCase):
    def test_timeout_is_unchecked_not_valid(self):
        import tempfile
        from unittest import mock
        from certdiag.cli import diagnose_one

        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.exe"
            f.write_bytes(b"MZ" + b"\0" * 0x80)
            base = {
                "path": str(f), "exists": True, "size": f.stat().st_size,
                "sha256": "0" * 64, "status": "Valid", "status_message": "ok",
                "signer": {"subject": "CN=Test"}, "signer_expired": False,
                "chain": {"chain_status": [], "elements": [{"subject": "CN=Test"}]},
                "crl_ocsp_urls": [], "error": None,
            }
            checked = dict(base)
            with mock.patch("certdiag.cli.collect", side_effect=[base, checked]), \
                 mock.patch("certdiag.cli.wv_verify", return_value={"hresult": 0, "name": "S_OK", "desc": "ok"}), \
                 mock.patch("certdiag.cli.wv_verify_timed",
                            return_value={"hresult": None, "error": "WinVerifyTrust 超时（1s）"}), \
                 mock.patch("certdiag.cli.find_catalog", return_value={"found": False}), \
                 mock.patch("certdiag.cli.probe_all", return_value=[]):
                rep = diagnose_one(f, offline=False, no_probe=True, timeout=5,
                                   revoke_mode="online", revoke_timeout=1)
            self.assertEqual(rep["diagnosis"]["category"], "valid_revocation_unchecked")
            self.assertEqual(rep["revocation_check"]["state"], "unchecked")
