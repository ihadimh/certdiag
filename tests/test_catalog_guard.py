# -*- coding: utf-8 -*-
"""目录成员校验的超时与缓存边界。"""
from __future__ import annotations

import time
import unittest
from unittest import mock


class TestCatalogTimeout(unittest.TestCase):
    def test_verify_catalog_timed_returns_error_on_timeout(self):
        from certdiag import winverify as W

        with mock.patch.object(W, "verify_catalog",
                               side_effect=lambda *a, **k: (time.sleep(0.3), {"hresult": 0})[1]):
            r = W.verify_catalog_timed("x.exe", "x.cat", "TAG", timeout=0.05)
        self.assertIsNone(r.get("hresult"))
        self.assertIn("超时", r.get("error") or "")

    def test_catalog_cache_is_bounded(self):
        import certdiag.cli as C

        old = dict(C._CAT_SIG_CACHE)
        C._CAT_SIG_CACHE.clear()
        try:
            def find(path, timeout=5.0):
                name = path.name
                return {"catalog_path": f"{name}.cat", "member_tag": "TAG",
                        "hash_alg": "SHA256"}

            with mock.patch.object(C, "find_catalog", side_effect=find), \
                 mock.patch.object(C, "collect", return_value={"status": "Valid",
                        "signer": {"subject": "CN=x"}, "chain": {"elements": []}}):
                for i in range(C._CAT_SIG_CACHE_MAX + 5):
                    C._catalog_info(C.Path(f"file{i}.exe"))
            self.assertLessEqual(len(C._CAT_SIG_CACHE), C._CAT_SIG_CACHE_MAX)
        finally:
            C._CAT_SIG_CACHE.clear()
            C._CAT_SIG_CACHE.update(old)
