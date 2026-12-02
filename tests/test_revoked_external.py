# -*- coding: utf-8 -*-
r"""外部真实吊销样本的可选测试入口。

默认 skip：不下载、不联网、不进 CI。
由维护者/贡献者在隔离 VM 中显式提供样本路径和 SHA256：

    set CERTDIAG_REVOKED_SAMPLE=C:\analysis\samples\sample.exe
    set CERTDIAG_REVOKED_SAMPLE_SHA256=<64 hex>
    python -m unittest tests.test_revoked_external

样本不提交、不复制回宿主机；测试只读诊断，不执行文件。
"""
from __future__ import annotations

import hashlib
import os
import unittest
from pathlib import Path

SAMPLE = os.environ.get("CERTDIAG_REVOKED_SAMPLE")
EXPECTED_SHA256 = os.environ.get("CERTDIAG_REVOKED_SAMPLE_SHA256")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _fixture_shape() -> bool:
    import json
    p = Path(__file__).resolve().parent / "fixtures" / "revoked_samples.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    return data.get("schema_version") == 1 and isinstance(data.get("samples"), list)


class TestFixture(unittest.TestCase):
    def test_fixture_template(self):
        self.assertTrue(_fixture_shape())


@unittest.skipUnless(SAMPLE and EXPECTED_SHA256,
                     "需要 CERTDIAG_REVOKED_SAMPLE + CERTDIAG_REVOKED_SAMPLE_SHA256")
class TestExternalRevokedSample(unittest.TestCase):
    def test_real_revoked_sample(self):
        from certdiag.cli import close_worker, diagnose_one

        path = Path(SAMPLE)
        self.assertTrue(path.is_file(), f"样本不存在：{path}")

        actual = _sha256(path)
        self.assertEqual(actual, EXPECTED_SHA256.lower(),
                         "样本 SHA256 与预期不符，拒绝继续诊断")

        try:
            rep = diagnose_one(
                path,
                offline=False,
                no_probe=False,
                timeout=60.0,
                revoke_mode="online",
                revoke_timeout=60.0,
            )
        finally:
            close_worker()

        diag = rep.get("diagnosis") or {}
        self.assertEqual(diag.get("category"), "revoked",
                         f"未归因为 revoked：{diag.get('category')} / {diag.get('cause')}")
        self.assertEqual(diag.get("verdict"), "invalid")
        self.assertEqual(diag.get("confidence"), "high")

        chain = (rep.get("chain") or {}).get("chain_status") or []
        self.assertTrue(any("Revoked" in str(x) for x in chain),
                        f"chain_status 未出现 Revoked：{chain}")
