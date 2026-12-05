# -*- coding: utf-8 -*-
"""P2-3：单次 worker 异常不应永久禁用 worker。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import certdiag.collect as C


class _BadWorker:
    def __init__(self):
        self.closed = 0

    def collect(self, *a, **k):
        raise RuntimeError("boom")

    def close(self):
        self.closed += 1


class TestWorkerFallback(unittest.TestCase):
    def setUp(self):
        self.old_worker = C._worker
        self.old_use = C._use_worker
        self.old_fail = C._worker_failures
        C._worker = None
        C._use_worker = True
        C._worker_failures = 0

    def tearDown(self):
        C._worker = self.old_worker
        C._use_worker = self.old_use
        C._worker_failures = self.old_fail

    def test_one_exception_keeps_worker_enabled(self):
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
            fh.write(b"MZ")
            path = fh.name
        try:
            with mock.patch("certdiag.collect.PowerShellWorker", _BadWorker), \
                 mock.patch("certdiag.collect._collect_subprocess",
                            return_value={"path": path, "status": "Valid"}) as sub:
                r1 = C.collect(path)
                self.assertEqual(r1.get("status"), "Valid")
                self.assertEqual(sub.call_count, 1)
                self.assertTrue(C._use_worker)
                self.assertIsNone(C._worker)
                # 第二次异常达到阈值，才禁用 worker；仍然只回退一次
                r2 = C.collect(path)
                self.assertEqual(r2.get("status"), "Valid")
                self.assertEqual(sub.call_count, 2)
                self.assertFalse(C._use_worker)
        finally:
            Path(path).unlink(missing_ok=True)
