# -*- coding: utf-8 -*-
"""时间戳绑定：messageImprint 与签名值一致、TSA 链/EKU 对置信度的影响。"""
from __future__ import annotations

import base64
import hashlib
import unittest
from pathlib import Path

from certdiag.timestamp import _enrich, _parse_tstinfo

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "signed_ok.exe"

SHA256_OID = bytes.fromhex("0609608648016503040201")


def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def build_tstinfo(digest: bytes, gen_time: bytes = b"20260710151657Z") -> bytes:
    alg = _tlv(0x30, SHA256_OID)
    imprint = _tlv(0x30, alg + _tlv(0x04, digest))
    body = b"".join([
        _tlv(0x02, b"\x01"),                       # version
        _tlv(0x06, b"\x2b\x06\x01\x04\x01\x82\x37"),  # policy（任意 OID）
        imprint,
        _tlv(0x02, b"\x01"),                       # serialNumber
        _tlv(0x18, gen_time),                      # genTime
    ])
    return _tlv(0x30, body)


class TestTstInfo(unittest.TestCase):
    def test_parse_imprint_and_time(self):
        digest = hashlib.sha256(b"hello").digest()
        info = _parse_tstinfo(build_tstinfo(digest))
        self.assertEqual(info["alg"], "2.16.840.1.101.3.4.2.1")
        self.assertEqual(info["digest"], digest)
        self.assertEqual(info["gen_time"], "20260710151657Z")

    def test_enrich_match_and_mismatch(self):
        sig = b"signature-value"
        good = base64.b64encode(hashlib.sha256(sig).digest()).decode()
        content = base64.b64encode(build_tstinfo(hashlib.sha256(sig).digest())).decode()
        r = _enrich({"file_signature_b64": base64.b64encode(sig).decode(),
                     "token_content_b64": content})
        self.assertTrue(r["imprint_ok"])
        self.assertEqual(r["imprint_alg"], "sha256")

        bad_content = base64.b64encode(build_tstinfo(b"\x00" * 32)).decode()
        r = _enrich({"file_signature_b64": base64.b64encode(sig).decode(),
                     "token_content_b64": bad_content})
        self.assertFalse(r["imprint_ok"])
        self.assertIn("不匹配", r["imprint_error"])


class TestAttribution(unittest.TestCase):
    def _diag(self, **ts):
        from certdiag.attrib import DiagInput, diagnose

        ts.setdefault("token_ok", True)
        ts.setdefault("tsa_subject", "CN=TSA")
        return diagnose(DiagInput(status="Valid", hresult=0, signer_expired=True,
                                  timestamp=ts))

    def test_full_verification_is_high(self):
        d = self._diag(imprint_ok=True, tsa_chain_ok=True, tsa_eku_ok=True,
                       tsa_revocation_checked=True, tsa_revocation_ok=True)
        self.assertEqual(d.category, "expired_with_timestamp_signature_ok")
        self.assertEqual(d.confidence, "high")

    def test_missing_tsa_revocation_is_medium(self):
        d = self._diag(imprint_ok=True, tsa_chain_ok=True, tsa_eku_ok=True)
        self.assertEqual(d.category, "expired_with_timestamp_signature_ok")
        self.assertEqual(d.confidence, "medium")

    def test_tsa_revoked_is_unknown(self):
        d = self._diag(imprint_ok=True, tsa_chain_ok=False, tsa_eku_ok=True,
                       tsa_revocation_checked=True, tsa_revocation_ok=False,
                       tsa_revocation_status="Revoked:The certificate is revoked.")
        self.assertEqual(d.category, "timestamp_tsa_revoked")
        self.assertEqual(d.verdict, "unknown")
        self.assertEqual(d.confidence, "medium")

    def test_binding_mismatch_is_unknown_low(self):
        d = self._diag(imprint_ok=False, tsa_chain_ok=True, tsa_eku_ok=True)
        self.assertEqual(d.category, "timestamp_binding_mismatch")
        self.assertEqual(d.verdict, "unknown")
        self.assertEqual(d.confidence, "low")

    def test_missing_chain_is_medium(self):
        d = self._diag(imprint_ok=True, tsa_chain_ok=False, tsa_eku_ok=True)
        self.assertEqual(d.category, "expired_with_timestamp_signature_ok")
        self.assertEqual(d.confidence, "medium")


@unittest.skipUnless(SAMPLE.exists(), "需要 samples/signed_ok.exe")
class TestRealToken(unittest.TestCase):
    def test_signed_sample_binds_and_chain_ok(self):
        from certdiag.timestamp import verify

        r = verify(SAMPLE)
        if not r.get("has_token"):
            self.skipTest("样本没有时间戳")
        self.assertTrue(r.get("token_ok"), r.get("error"))
        # 绑定与 EKU 是确定性的；链依赖机器的根证书库，CI 上可能连不上
        self.assertTrue(r.get("imprint_ok"), r.get("imprint_error"))
        self.assertTrue(r.get("tsa_eku_ok"))
        if r.get("tsa_chain_ok") is not True:
            self.skipTest(f"TSA 链在当前环境不可建：{r.get('tsa_chain_status')}")
