# -*- coding: utf-8 -*-
"""非 Windows 平台：导入不能崩，调用要抛可捕获的类型化异常。"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path


@unittest.skipIf(sys.platform == "win32", "仅在非 Windows 上验证平台守卫")
class TestNonWindows(unittest.TestCase):
    def test_imports_do_not_load_dlls(self):
        import certdiag.catalog  # noqa: F401
        import certdiag.winverify  # noqa: F401

    def test_catalog_raises_typed_error(self):
        from certdiag import catalog
        from certdiag.errors import UnsupportedPlatformError

        with self.assertRaises(UnsupportedPlatformError):
            catalog.find_catalog("x.exe")

    def test_winverify_raises_typed_error(self):
        from certdiag import winverify
        from certdiag.errors import UnsupportedPlatformError

        with self.assertRaises(UnsupportedPlatformError):
            winverify.verify("x.exe")

    def test_attribute_raises_typed_error(self):
        from certdiag import attribute
        from certdiag.errors import UnsupportedPlatformError

        with self.assertRaises(UnsupportedPlatformError):
            attribute("x.exe")


class TestFakeNonWindowsSubprocess(unittest.TestCase):
    """在 Windows 上也能验证：把 sys.platform 伪装成 linux，导入与调用都应安全。"""

    def test_fake_linux_guards(self):
        root = Path(__file__).resolve().parent.parent
        code = (
            "import sys; sys.platform = 'linux'\n"
            "import certdiag, certdiag.catalog as c, certdiag.winverify as w\n"
            "from certdiag.errors import UnsupportedPlatformError\n"
            "for fn in (lambda: c.find_catalog('x.exe'), lambda: w.verify('x.exe'),"
            " lambda: certdiag.attribute('x.exe')):\n"
            "    try:\n"
            "        fn()\n"
            "    except UnsupportedPlatformError:\n"
            "        pass\n"
            "    else:\n"
            "        raise SystemExit('missing UnsupportedPlatformError')\n"
            "print('ok')\n"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=root,
                              capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ok", proc.stdout)
