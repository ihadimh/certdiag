# -*- coding: utf-8 -*-
"""Action 参数解析：带空格的路径/参数不能被空白拆坏。"""
from __future__ import annotations

import unittest


class TestActionArgs(unittest.TestCase):
    def test_quoted_path_with_spaces(self):
        from certdiag.action_cli import split_args

        self.assertEqual(split_args('"C:\\Program Files\\app.exe"'),
                         ["C:\\Program Files\\app.exe"])

    def test_multiple_paths_and_args(self):
        from certdiag.action_cli import split_args

        self.assertEqual(
            split_args('a.exe "C:\\Program Files\\b.dll" --no-probe'),
            ["a.exe", "C:\\Program Files\\b.dll", "--no-probe"])
        self.assertEqual(
            split_args('--sarif "C:\\Program Files\\out.sarif"'),
            ["--sarif", "C:\\Program Files\\out.sarif"])

    def test_unclosed_quote_is_error(self):
        from certdiag.action_cli import split_args

        with self.assertRaises(ValueError):
            split_args('"C:\\Program Files\\app.exe')

    def test_command_passes_paths_before_flags(self):
        from certdiag.action_cli import build_command

        cmd = build_command(["C:\\a b\\x.exe"], ["--no-probe"], "invalid", "r.sarif")
        self.assertIn("C:\\a b\\x.exe", cmd)
        self.assertIn("--fail-on", cmd)
        self.assertEqual(cmd[cmd.index("--fail-on") + 1], "invalid")

    def test_invalid_fail_on(self):
        from certdiag.action_cli import build_command

        with self.assertRaises(ValueError):
            build_command(["x.exe"], [], "bogus", "r.sarif")
