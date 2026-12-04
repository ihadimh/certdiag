# -*- coding: utf-8 -*-
"""证据层：冲突检测、置信度推导、未检查项。"""
import unittest

from certdiag.evidence import (adjust_confidence, collect_signals, find_conflicts,
                               not_checked)


def base(**kw):
    d = {"status": "Valid", "hresult": 0, "pe": {"is_pe": True, "truncated": False,
                                                 "trailing_after_signature": 0}}
    d.update(kw)
    return d


class TestConflicts(unittest.TestCase):
    def test_status_valid_vs_winverifytrust_error(self):
        c = base(hresult=0x80096011, hresult_name="TRUST_E_MALFORMED_SIGNATURE")
        self.assertEqual(len(find_conflicts(collect_signals(c), c)), 1)

    def test_normal_case_has_no_conflict(self):
        c = base()
        self.assertEqual(find_conflicts(collect_signals(c), c), [])

    def test_catalog_return_is_not_conflict(self):
        # 目录签名场景 WinVerifyTrust 正常返回 0x800B0100，不算矛盾
        c = base(hresult=0x800B0100)
        self.assertEqual(find_conflicts(collect_signals(c), c), [])

    def test_truncated_pe_conflicts_with_valid(self):
        c = base(pe={"is_pe": True, "truncated": True})
        self.assertEqual(len(find_conflicts(collect_signals(c), c)), 1)

    def test_non_pe_conflicts_with_valid(self):
        c = base(pe={"is_pe": False, "truncated": False, "reason": "没有 MZ 头"})
        self.assertEqual(len(find_conflicts(collect_signals(c), c)), 1)


class TestNotChecked(unittest.TestCase):
    def test_revocation_off_is_listed(self):
        rev = {"mode": "off", "effective": "off", "state": "unchecked", "reason": ""}
        out = not_checked(base(), revocation=rev)
        self.assertTrue(any("吊销" in m for m in out))

    def test_catalog_member_only_when_catalog_used(self):
        out_no = not_checked(base(), catalog={"found": False})
        self.assertFalse(any("成员校验" in m for m in out_no))
        out_yes = not_checked(base(), catalog={"found": True})
        self.assertTrue(any("成员校验" in m for m in out_yes))


class TestConfidence(unittest.TestCase):
    def test_conflict_forces_low(self):
        level, basis = adjust_confidence("high", [{"a": 1}], [])
        self.assertEqual(level, "low")
        self.assertIn("冲突", basis)

    def test_collect_failure_limits_to_medium(self):
        level, basis = adjust_confidence("high", [], ["全部签名信息（采集失败）"])
        self.assertEqual(level, "medium")

    def test_no_change_without_conflict(self):
        level, basis = adjust_confidence("high", [], ["吊销状态（档位 off）"])
        self.assertEqual(level, "high")
        self.assertIn("一致", basis)

    def test_never_upgrades(self):
        level, _ = adjust_confidence("low", [], [])
        self.assertEqual(level, "low")


class TestStrictMode(unittest.TestCase):
    """只对能保证的事下结论：有缺口就不给 valid。"""

    def _diag(self, verdict="valid", confidence="high"):
        from certdiag.attrib import Diagnosis

        return Diagnosis(category="x", verdict=verdict, cause="c",
                         confidence=confidence, advice=[], evidence=[])

    def test_unchecked_revocation_blocks_valid(self):
        from certdiag.evidence import apply_strict

        d = self._diag()
        changed, crit = apply_strict(d, ["吊销状态（档位 off）"])
        self.assertTrue(changed)
        self.assertEqual(d.verdict, "unknown")
        self.assertEqual(d.confidence, "low")

    def test_strong_invalid_is_not_downgraded(self):
        from certdiag.evidence import apply_strict

        d = self._diag(verdict="invalid")
        changed, _ = apply_strict(d, ["吊销状态（档位 off）"])
        self.assertFalse(changed)
        self.assertEqual(d.verdict, "invalid")

    def test_catalog_recheck_is_not_critical(self):
        from certdiag.evidence import apply_strict

        d = self._diag()
        changed, _ = apply_strict(d, ["目录签名的独立复核（成员校验依赖 Windows 的结果）"])
        self.assertFalse(changed)
        self.assertEqual(d.verdict, "valid")


class TestMultiSignerNotice(unittest.TestCase):
    def test_multiple_signers_and_tokens_are_listed(self):
        from certdiag.evidence import not_checked
        out = not_checked({"path": "x.exe", "pe": {"is_pe": True}, "signer_count": 2,
                           "token_count": 2},
                          timestamp={"has_signature": True, "token_ok": True,
                                     "imprint_ok": True, "tsa_chain_ok": True,
                                     "tsa_eku_ok": True})
        text = " ".join(out)
        self.assertIn("多签名", text)
        self.assertIn("多个时间戳令牌", text)


class TestUncheckedRevocationCount(unittest.TestCase):
    def test_counts_reports_with_revocation_in_not_checked(self):
        from certdiag.cli import count_unchecked_revocation
        reports = [
            {"diagnosis": {"not_checked": ["吊销状态（档位 off）", "TSA 吊销状态"]}},
            {"diagnosis": {"not_checked": ["目录签名（该文件未使用）"]}},
            {"diagnosis": {}},
        ]
        self.assertEqual(count_unchecked_revocation(reports), 1)


class TestTsaRevocationNotice(unittest.TestCase):
    def test_checked_tsa_revocation_not_listed(self):
        from certdiag.evidence import not_checked
        out = not_checked({"path": "x.exe", "pe": {"is_pe": True}},
                          timestamp={"has_signature": True, "token_ok": True,
                                     "imprint_ok": True, "tsa_chain_ok": True,
                                     "tsa_eku_ok": True, "tsa_revocation_checked": True})
        self.assertNotIn("TSA 吊销状态", out)


class TestMultiSignerFromTimestamp(unittest.TestCase):
    def test_timestamp_counts_are_used(self):
        from certdiag.evidence import not_checked
        out = not_checked({"path": "x.exe", "pe": {"is_pe": True}},
                          timestamp={"has_signature": True, "token_ok": True,
                                     "imprint_ok": True, "tsa_chain_ok": True,
                                     "tsa_eku_ok": True,
                                     "tsa_revocation_checked": True,
                                     "signer_count": 2, "token_count": 2})
        text = " ".join(out)
        self.assertIn("多签名", text)
        self.assertIn("多个时间戳令牌", text)
