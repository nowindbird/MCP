#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3 新增优化三路分诊 + 证据核验的单元测试（不依赖外部服务）。"""
from __future__ import annotations

import unittest

from detector_v3.algos import alert_triage as AT
from detector_v3.algos import evidence_audit as EA


class TestCostSensitiveTriage(unittest.TestCase):
    def test_cost_threshold_formula(self):
        self.assertAlmostEqual(AT.cost_threshold(1.0, 10.0), 1.0 / 11.0)
        # 漏报越贵 → 阈值越低 → 越倾向保留告警
        self.assertLess(AT.cost_threshold(1.0, 100.0),
                        AT.cost_threshold(1.0, 10.0))
        with self.assertRaises(ValueError):
            AT.cost_threshold(0, 10)

    def test_high_score_escalates_without_calibration(self):
        r = AT.triage(0.9, AT.cost_threshold())
        self.assertEqual(r["action"], "escalate")
        self.assertIsNone(r["suppression_guarantee"])

    def test_no_calibration_never_suppresses(self):
        r = AT.triage(0.01, AT.cost_threshold())
        self.assertEqual(r["action"], "review")
        self.assertIn("no calibration", r["reason"])

    def test_min_suppressions_scales_with_budget(self):
        strict = AT.min_suppressions_for_budget(0.01, 0.10)
        loose = AT.min_suppressions_for_budget(0.10, 0.10)
        self.assertGreater(strict, loose)
        self.assertGreater(strict, 1000)

    def test_certification_requires_enough_samples(self):
        # 0 误抑制但样本不足 → 不认证
        r = AT.certify_suppression([0] * 20, budget=0.05, delta=0.10)
        self.assertFalse(r["certified"])
        self.assertGreater(r["min_suppressions_required"], 20)
        # 样本足够且零误抑制 → 认证通过
        n = AT.min_suppressions_for_budget(0.05, 0.10)
        r2 = AT.certify_suppression([0] * n, budget=0.05, delta=0.10)
        self.assertTrue(r2["certified"])
        self.assertAlmostEqual(r2["observed_rate"], 0.0)

    def test_false_suppressions_break_budget(self):
        n = AT.min_suppressions_for_budget(0.10, 0.10) * 2
        labels = [1] * 5 + [0] * (n - 5)  # 误抑制率 5% > 10% 上界? 需看 hoeffding
        r = AT.certify_suppression(labels, budget=0.01, delta=0.10)
        self.assertFalse(r["certified"])
        self.assertGreater(r["p_upper"], 0.01)

    def test_end_to_end_suppress(self):
        n = AT.min_suppressions_for_budget(0.05, 0.10)
        rows = [{"score": 0.01, "label": 0} for _ in range(n)]
        rows += [{"score": 0.95, "label": 1} for _ in range(n)]
        r = AT.triage(0.01, AT.cost_threshold(1.0, 10.0),
                      calibration_rows=rows, budget=0.05, delta=0.10)
        self.assertEqual(r["action"], "suppress")
        self.assertTrue(r["suppression_guarantee"]["certified"])


class TestEvidenceAudit(unittest.TestCase):
    def test_parse_refs(self):
        refs = EA.parse_refs(
            "rule:M5 + path:src/a.js + chain:S1->S2 + seq:3")
        kinds = {k for k, _ in refs}
        self.assertTrue({"rule", "path", "chain", "seq"} <= kinds)

    def test_generic_reason_is_unverified_and_demoted(self):
        merged = {"security_level": "HIGH_RISK"}
        audit = EA.audit_evidence(merged, ["static scan hits"])
        self.assertEqual(audit["decision_kind"], "unverified")
        self.assertTrue(audit["demoted"])
        self.assertEqual(audit["level_after"], "REVIEW")
        self.assertEqual(len(audit["unverified"]), 1)

    def test_referenced_high_claim_survives(self):
        merged = {"security_level": "HIGH_RISK"}
        audit = EA.audit_evidence(
            merged, ["runtime EIT->PAT->NAT sequence rule:M5 path:a.js"])
        self.assertEqual(audit["decision_kind"], "verified")
        self.assertFalse(audit["demoted"])
        self.assertEqual(audit["level_after"], "HIGH_RISK")
        self.assertEqual(audit["verified"][0]["strength"], "strong")

    def test_field_value_reference_is_verifiable(self):
        # v2 自由文本里的 static=malicious / crit>=1 也应算可回溯引用
        merged = {"security_level": "HIGH_RISK"}
        audit = EA.audit_evidence(
            merged, ["static=malicious + CRITICAL/runtime corroboration"])
        self.assertEqual(audit["decision_kind"], "verified")
        self.assertEqual(audit["verified"][0]["strength"], "field")
        self.assertFalse(audit["demoted"])

    def test_low_tier_generic_reason_not_blocked(self):
        merged = {"security_level": "REVIEW"}
        audit = EA.audit_evidence(merged, ["chain=REACHABLE (intra)"])
        self.assertFalse(audit["demoted"])
        self.assertEqual(audit["level_after"], "REVIEW")

    def test_dependent_merge(self):
        rows = [
            {"repo": "S1", "security_level": "HIGH_RISK",
             "session_signal": "REACHABLE", "static_crit": 2,
             "align_signal": "DANGER", "monitor_verdict": ""},
            {"repo": "S2", "security_level": "HIGH_RISK",
             "session_signal": "REACHABLE", "static_crit": 0,
             "align_signal": "CLEAN", "monitor_verdict": ""},
            {"repo": "S3", "security_level": "HIGH_RISK",
             "session_signal": "REACHABLE", "static_crit": 0,
             "align_signal": "CLEAN", "monitor_verdict": ""},
        ]
        out = EA.merge_dependent(rows)
        self.assertEqual(out[0]["security_level"], "HIGH_RISK")
        self.assertEqual(out[1]["security_level"], "REVIEW")
        self.assertEqual(out[2]["security_level"], "REVIEW")
        self.assertEqual(out[1]["decision_kind"], "dependent")
        self.assertEqual(out[1]["dependent_on"], "S1")
        # 原列表未被修改
        self.assertEqual(rows[1]["security_level"], "HIGH_RISK")

    def test_dependent_merge_keeps_independent_evidence(self):
        rows = [
            {"repo": "S1", "security_level": "HIGH_RISK",
             "session_signal": "REACHABLE", "static_crit": 1},
            {"repo": "S2", "security_level": "HIGH_RISK",
             "session_signal": "REACHABLE", "static_crit": 0,
             "causal_paths": 1},
        ]
        out = EA.merge_dependent(rows)
        self.assertEqual(out[1]["security_level"], "HIGH_RISK")


if __name__ == "__main__":
    unittest.main()
