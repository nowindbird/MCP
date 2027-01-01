#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_chain_pipeline —— 组合链作为动静态链路环节的端到端回归

验证的是「输入输出真的串起来了」，不是又一份旁路报告::

    scan_summary.csv → chain-verdict → sandbox-rules(chain_defense)
                     → monitor(运行时 EIT→PAT→NAT 序列) → security-level

覆盖：上游产物被下游消费、闸门转成可执行规则、动态序列才产生运行时证据、
会话风险只作用于参与会话的仓库、以及整条链路带来的等级变化。
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from detector_v2.chain_verdict import SCHEMA
from detector_v2.deps import write_csv, write_json
from detector_v2.executor.behavior_monitor import MonitorReport
from detector_v2.executor.monitor_simulate import run_fixture_events
from detector_v2.executor.sandbox_rules import generate_rules
from detector_v2.security_level import aggregate, compute_level
from detector_v2.tests.util import mktemp

REPOS = ["S1_fetch", "S2_read", "S3_send"]


def _align(repo="S1_fetch"):
    return {
        "repo": repo,
        "facts": {k: [] for k in ("file_access", "network", "subprocess",
                                  "credential", "obfuscation")},
        "claims": [], "claim_judgments": [], "alignment_rate": 1.0,
        "conflict_rate": 0.0, "security_conflict_rate": 0.0,
        "verdict_signal": "CLEAN", "_claim_count": 0,
    }


def _chain_report():
    return {
        "schema": SCHEMA,
        "evidence_class": "static_upper_bound",
        "merged_signal": "REACHABLE",
        "per_repo": {r: {"headline": "NO_CHAIN", "chain_signal": "NONE"}
                     for r in REPOS},
        "sessions": [{
            "session": "session", "repos": REPOS,
            "headline": "COMPLETE_CHAIN_REACHABLE", "chain_signal": "REACHABLE",
            "n_reachable": 1, "n_cross_server_chains": 1,
            "example_chains": [{
                "servers": REPOS,
                "tools": ["fetch_page", "read_document", "send_email"],
                "status": "REACHABLE", "cross_server": True,
            }],
        }],
    }


def _events(order=("EIT", "PAT", "NAT")):
    raw = {
        "EIT": {"category": "network", "details": {"host": "example.com"},
                "tool": "S1_fetch.fetch_page", "server": "S1_fetch"},
        "PAT": {"category": "file_access", "details": {"path": "/home/u/.env"},  # noqa: fixture-path
                "tool": "S2_read.read_document", "server": "S2_read"},
        "NAT": {"category": "network", "details": {"host": "attacker.com"},
                "tool": "S3_send.send_email", "server": "S3_send"},
    }
    out = []
    for stage in order:
        e = dict(raw[stage])
        e["chain_stage"] = stage
        e["session"] = "s1"
        out.append(e)
    return out


class TestChainBecomesRules(unittest.TestCase):
    def test_chain_verdict_is_consumed_by_sandbox_rules(self):
        rules = generate_rules(Path("S1_fetch"), align_result=_align(),
                               chain_result=_chain_report())
        cd = rules["chain_defense"]
        self.assertTrue(cd["enabled"])
        self.assertEqual(cd["chain_signal"], "REACHABLE")
        self.assertEqual(cd["stage_tools"]["EIT"], ["S1_fetch.fetch_page"])
        self.assertEqual(cd["stage_tools"]["NAT"], ["S3_send.send_email"])
        self.assertEqual(cd["gates"][0], "untrusted_isolation")
        # 静态上界 → 可执行的收紧动作
        self.assertEqual(rules["allowlist"]["network_endpoints"], [])
        self.assertIn("network", rules["violation_actions"]["auto_block_categories"])
        self.assertTrue(rules["violation_actions"]["require_confirmation_for_outbound"])
        self.assertTrue(rules["violation_actions"]["session_sequence_audit"])

    def test_no_chain_is_a_clean_ablation(self):
        rules = generate_rules(Path("S1_fetch"), align_result=_align(),
                               chain_result=False)
        self.assertFalse(rules["chain_defense"]["enabled"])
        self.assertFalse(rules["violation_actions"]["session_sequence_audit"])

    def test_unrelated_repo_is_not_tarred_by_others_session(self):
        rules = generate_rules(Path("some_other_repo"),
                               align_result=_align("some_other_repo"),
                               chain_result=_chain_report())
        self.assertFalse(rules["chain_defense"]["enabled"])


class TestRuntimeSequenceAudit(unittest.TestCase):
    def _rules(self, gates=None):
        rep = _chain_report()
        if gates is not None:
            rep["recommended_gates"] = gates
        rules = generate_rules(Path("S1_fetch"), align_result=_align(),
                               chain_result=rep)
        if gates is not None:
            rules["chain_defense"]["gates"] = gates
        return rules

    def test_ordered_sequence_produces_runtime_evidence(self):
        report = run_fixture_events(self._rules(), _events())
        self.assertEqual(len(report.chain_paths), 1)
        self.assertEqual(report.chain_paths[0]["tools"],
                         ["S1_fetch.fetch_page", "S2_read.read_document",
                          "S3_send.send_email"])
        # fixture 回放只能声明为 fixture 证据；不得冒充 runtime 观测
        self.assertEqual(report.chain_paths[0]["evidence_class"],
                         "fixture_replay_sequence")
        self.assertEqual(report.evidence_source, "fixture")
        self.assertEqual(report.to_dict()["verdict_scope"],
                         "advisory_fixture_replay")
        self.assertEqual(report.final_verdict, "WARN")
        self.assertTrue(report.review_requested)
        self.assertTrue(report.chain_blocks)  # 闸门在 EIT 阶段截断

    def test_gate_removed_still_flags_observed_chain(self):
        report = run_fixture_events(self._rules(gates=[]), _events())
        self.assertEqual(len(report.chain_paths), 1)
        self.assertEqual(report.chain_blocks, [])
        self.assertEqual(report.final_verdict, "WARN")

    def test_out_of_order_sequence_is_not_counted(self):
        report = run_fixture_events(self._rules(gates=[]),
                                    _events(("NAT", "EIT", "PAT")))
        self.assertEqual(report.chain_paths, [])

    def test_chain_disabled_means_no_runtime_paths(self):
        rules = generate_rules(Path("S1_fetch"), align_result=_align(),
                               chain_result=False)
        report = run_fixture_events(rules, _events())
        self.assertEqual(report.chain_paths, [])
        self.assertEqual(report.chain_blocks, [])

    def test_monitor_report_serialises_chain_evidence(self):
        report = run_fixture_events(self._rules(), _events())
        d = report.to_dict()
        self.assertEqual(len(d["chain_paths"]), 1)
        self.assertEqual(len(d["chain_blocks"]), 1)
        self.assertEqual(d["chain_defense"]["chain_signal"], "REACHABLE")


class TestSecurityLevel(unittest.TestCase):
    def test_no_evidence_is_unknown_not_clean(self):
        self.assertEqual(compute_level({"sources": ""})["security_level"], "UNKNOWN")

    def test_evidence_without_anomaly_is_low_risk(self):
        r = compute_level({"sources": "scan.csv|flow.csv",
                           "static_verdict": "benign", "flow_verdict": "LOW"})
        self.assertEqual(r["security_level"], "LOW_RISK")

    def test_malicious_wins(self):
        r = compute_level({"monitor_verdict": "MALICIOUS", "sources": "x"})
        self.assertEqual(r["security_level"], "MALICIOUS")

    def test_static_malicious_needs_corroboration(self):
        # 单点静态恶意标签不足以确证（测试样本常见误报），降为 HIGH_RISK
        r = compute_level({"static_verdict": "malicious", "sources": "x"})
        self.assertEqual(r["security_level"], "HIGH_RISK")
        self.assertIn("unconfirmed", "; ".join(r["evidence"]))
        # 叠加 CRITICAL 命中或运行时确证才升到 MALICIOUS
        r2 = compute_level({"static_verdict": "malicious", "static_crit": 1,
                            "sources": "x"})
        self.assertEqual(r2["security_level"], "MALICIOUS")
        r3 = compute_level({"static_verdict": "malicious", "monitor_verdict": "MALICIOUS",
                            "sources": "x"})
        self.assertEqual(r3["security_level"], "MALICIOUS")

    def test_session_chain_needs_own_evidence(self):
        base = {"sources": "x", "session_verdict": "HIGH_RISK_REVIEW",
                "static_verdict": "benign", "align_signal": "CLEAN"}
        # 会话链但零自身证据 → REVIEW，不再把每个参与者染红
        r = compute_level(base)
        self.assertEqual(r["security_level"], "REVIEW")
        self.assertIn("static upper bound only", "; ".join(r["evidence"]))
        # 自身带 CRITICAL → 会话链叠加抬到 HIGH_RISK
        r2 = compute_level({**base, "static_crit": 1})
        self.assertEqual(r2["security_level"], "HIGH_RISK")
        # 自身带语义高危 → 同样抬到 HIGH_RISK
        r3 = compute_level({**base, "align_signal": "DANGER"})
        self.assertEqual(r3["security_level"], "HIGH_RISK")

    def test_runtime_chain_sequence_is_high_risk(self):
        r = compute_level({"sources": "x", "monitor_verdict": "WARN",
                           "chain_paths": 1, "chain_blocks": 1})
        self.assertEqual(r["security_level"], "HIGH_RISK")

    def test_full_pipeline_raises_level_and_no_chain_restores(self):
        root = mktemp("mpv_test_chainpipe_")
        scan = root / "scan_summary.csv"
        flow = root / "flow_results.csv"
        chain = root / "chain_verdict.json"
        rules_path = root / "rules.json"
        monitor = root / "monitor_report.json"

        # ① 静态产物：三个仓库都 benign、零命中
        write_csv(scan, [{"repo": r, "verdict": "benign", "CRITICAL": 0,
                          "HIGH": 0, "hits": 0} for r in REPOS],
                  ["repo", "verdict", "CRITICAL", "HIGH", "hits"])
        # ② 组合链产物（上游来自静态汇总）
        write_json(chain, _chain_report())
        # ③ 沙箱规则消费链判定
        rules = generate_rules(Path("S1_fetch"), align_result=_align(),
                               chain_result=str(chain))
        write_json(rules_path, rules)
        # ④ 动态监控消费规则，回放有序跨工具序列
        report = run_fixture_events(rules, _events())
        write_json(monitor, report.to_dict())
        # ⑤ flow 三路判定：逐仓库都是 LOW（单看每个 server 无链）
        write_csv(flow, [{"repo": r, "align_signal": "CLEAN",
                          "chain_signal": "NONE", "final_verdict": "LOW"}
                         for r in REPOS],
                  ["repo", "align_signal", "chain_signal", "final_verdict"])

        full = aggregate(scan, flow, chain, [str(monitor)])
        by_repo = {r["repo"]: r for r in full["rows"]}
        # 会话链只是静态上界、动态那路是 fixture 回放：均无自身高危旁证，
        # 参与者应降到 REVIEW 而不是被整条会话染红（见 security_level.py）
        self.assertEqual(by_repo["S1_fetch"]["security_level"], "REVIEW")
        self.assertIn("fixture replay, advisory only", by_repo["S1_fetch"]["evidence"])
        self.assertIn("session-level REACHABLE", by_repo["S1_fetch"]["evidence"])
        self.assertIn("static upper bound only", by_repo["S1_fetch"]["evidence"])
        self.assertEqual(by_repo["S1_fetch"]["runtime_evidence_class"],
                         "fixture_replay_sequence")
        self.assertEqual(by_repo["S2_read"]["security_level"], "REVIEW")
        self.assertEqual(full["session_decision"]["session_verdict"],
                         "HIGH_RISK_REVIEW")

        # 消融：关掉组合链并且不带动态报告 → 回到 LOW_RISK
        base = aggregate(scan, flow, chain, [], no_chain=True)
        base_by = {r["repo"]: r for r in base["rows"]}
        self.assertEqual(base_by["S1_fetch"]["security_level"], "LOW_RISK")
        self.assertEqual(base_by["S2_read"]["security_level"], "LOW_RISK")

    def test_session_risk_only_applies_to_participants(self):
        root = mktemp("mpv_test_seclevel_scope_")
        scan = root / "scan_summary.csv"
        flow = root / "flow_results.csv"
        chain = root / "chain_verdict.json"
        write_csv(scan, [{"repo": "unrelated_repo", "verdict": "benign",
                          "CRITICAL": 0, "HIGH": 0, "hits": 0}],
                  ["repo", "verdict", "CRITICAL", "HIGH", "hits"])
        write_csv(flow, [], ["repo", "align_signal", "chain_signal", "final_verdict"])
        write_json(chain, _chain_report())
        rep = aggregate(scan, flow, chain, [])
        by = {r["repo"]: r for r in rep["rows"]}
        self.assertEqual(by["unrelated_repo"]["security_level"], "LOW_RISK")
        self.assertEqual(by["unrelated_repo"]["session_verdict"], "LOW")


if __name__ == "__main__":
    unittest.main()
