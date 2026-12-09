# -*- coding: utf-8 -*-
"""全面检查时发现的行为回归：扩展名、重复路径、临时目录优先级。"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


class TestExpandExtensions(unittest.TestCase):
    def test_pe_extensions_cover_documented_pe_types(self):
        from certdiag.cli import PE_EXT

        for ext in (".efi", ".scr", ".drv", ".psm1", ".psd1"):
            self.assertIn(ext, PE_EXT)

    def test_same_directory_twice_is_deduped(self):
        from certdiag.cli import _expand

        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.exe").write_bytes(b"MZ")
            Path(d, "b.dll").write_bytes(b"MZ")
            got = _expand([d, d])
        self.assertEqual(sorted(x.name for x in got), ["a.exe", "b.dll"])

    def test_worker_dir_prefers_localappdata(self):
        from certdiag import psworker as W

        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": d, "CERTDIAG_TMP": ""}, clear=False):
                first = W._candidate_dirs()[0]
        self.assertEqual(first, Path(d) / "certdiag" / "worker")
