# -*- coding: utf-8 -*-
"""批量保护与置信度门禁。"""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

import certdiag.cli as cli

CMD = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"


class TestHelpers(unittest.TestCase):
    def test_count_below_confidence(self):
        reports = [
            {"diagnosis": {"confidence": "low"}},
            {"diagnosis": {"confidence": "medium"}},
            {"diagnosis": {"confidence": "high"}},
        ]
        self.assertEqual(cli.count_below_confidence(reports, "high"), 2)
        self.assertEqual(cli.count_below_confidence(reports, "medium"), 1)
        self.assertEqual(cli.count_below_confidence(reports, "low"), 0)

    def test_apply_limits_by_count(self):
        files = [Path("a"), Path("b"), Path("c")]
        kept, skipped = cli._apply_limits(files, limit=2)
        self.assertEqual(kept, [Path("a"), Path("b")])
        self.assertEqual(skipped, [])


@unittest.skipUnless(CMD.exists(), "需要 Windows 系统文件")
class TestCliLimits(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        shutil.copy2(CMD, self.dir / "a.exe")
        shutil.copy2(CMD, self.dir / "b.exe")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _run(self, argv):
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(argv)
        finally:
            cli.close_worker()
        return code, out.getvalue(), err.getvalue()

    def test_limit(self):
        code, _, err = self._run([str(self.dir), "--offline", "-q", "--limit", "1"])
        self.assertEqual(code, 0)
        self.assertIn("[截断]", err)

    def test_max_size_skips_all(self):
        code, _, err = self._run([str(self.dir), "--offline", "-q",
                                  "--max-size", "0.001"])
        self.assertEqual(code, 3)
        self.assertIn("跳过", err)

    def test_min_confidence_high_on_medium(self):
        # not_pe_file 是稳定的 medium，不依赖样本/系统签名状态
        d = Path(tempfile.mkdtemp())
        try:
            f = d / "not_pe.exe"
            f.write_bytes(b"MZ" + b"\0" * 0x100)
            code, _, err = self._run([str(f), "--offline", "-q",
                                      "--min-confidence", "high"])
            self.assertEqual(code, 2, err)
            self.assertIn("置信度不足", err)

            code, _, _ = self._run([str(f), "--offline", "-q",
                                    "--min-confidence", "medium"])
            self.assertEqual(code, 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)
