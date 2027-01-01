#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构守卫：把 README 里的目录/依赖约定变成可执行的断言。

这些规则本身不带检测能力，但它们是「结构不被慢慢改坏」的唯一保障：
重构后最容易发生的就是有人在包根再放一个 ``foo.py``、顺手写个
``sys.path.insert``、或者自己拼 ``output/xxx`` 路径，然后结果再也对不上。

约定（与 detector_v3/README.md「依赖约定」一致）
------------------------------------------------
* 算法只在 ``detector_v3/algos/``；包根只放流水线骨架与编排。
* 跨模块依赖只走 ``deps``；禁止平铺导入、禁止包根模块互相注入搜索路径。
* 仅两个引导点允许改搜索路径：``chain_compose`` 加载投稿制品内核、
  ``selftest`` 以脚本方式独立运行；其余一律禁止。
* 不写绝对路径（换机器就崩）；合成事件里的假路径须显式标注；不写裸 except 语句。

规则检查一律基于 AST，不扫描注释与文档字符串里的示例代码。
"""
from __future__ import annotations

import ast
import importlib
import re
import unittest
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent
ROOT_MODULES = sorted(p.name for p in PKG.glob("*.py"))
ALGO_MODULES = sorted(p.name for p in (PKG / "algos").glob("*.py"))

# 算法模块必须待在 algos/ 里；出现在包根说明结构回退。
ALGO_NAMES = {
    "calibration.py", "cascade.py", "align_local.py", "semantic_backend.py",
    "ifc_labels.py", "chain_facts.py", "gate_optimizer.py", "policy_diff.py",
    "causal_replay.py", "melon_online.py", "prevalence_estimate.py",
    "alert_triage.py", "evidence_audit.py",
}
SYS_PATH_ALLOWED = {
    "chain_compose.py",  # 投稿制品 mcp_audit 内核加载点
    "selftest.py",       # `python detector_v3/selftest.py` 独立运行引导
}


def _sources():
    for p in PKG.rglob("*.py"):
        # .tmp/ 是单测生成的样本目录，里面故意有含空字节的坏文件，不是源码。
        if any(part.startswith(".") or part == "__pycache__" for part in p.parts):
            continue
        yield p, p.read_text(encoding="utf-8", errors="replace")


def _parsed():
    """(path, source, AST)：用语法树判定，避免把文档字符串当代码。"""
    for p, text in _sources():
        yield p, text, ast.parse(text, filename=str(p))


class TestLayout(unittest.TestCase):
    def test_algorithm_modules_live_in_algos(self):
        stray = sorted(ALGO_NAMES & set(ROOT_MODULES))
        self.assertEqual(stray, [], "算法模块必须放在 detector_v3/algos/：%s" % stray)

    def test_root_stays_small(self):
        # 包根是流水线骨架，不是杂物间；超过 25 个模块通常意味着该下沉了。
        self.assertLessEqual(len(ROOT_MODULES), 25,
                             "包根模块过多（%d）：%s" % (len(ROOT_MODULES), ROOT_MODULES))

    def test_algos_package_is_flat_and_explicit(self):
        self.assertIn("__init__.py", ALGO_MODULES)
        self.assertEqual(set(ALGO_MODULES) - {"__init__.py"}, ALGO_NAMES)


class TestDependencyRules(unittest.TestCase):
    def test_no_sys_path_injection_outside_the_kernel_loader(self):
        offenders = []
        for p, _text, tree in _parsed():
            if p.parent.name == "tests" or p.name in SYS_PATH_ALLOWED:
                continue
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("insert", "append")):
                    continue
                owner = node.func.value
                if (isinstance(owner, ast.Attribute) and owner.attr == "path"
                        and isinstance(owner.value, ast.Name)
                        and owner.value.id == "sys"):
                    offenders.append(p.relative_to(PKG).as_posix())
                    break
        self.assertEqual(offenders, [], "只允许两个引导点注入搜索路径：%s" % offenders)

    def test_no_flat_imports(self):
        bad = re.compile(r"^\s*(?:from|import)\s+(config|deps|fileio|align_rate|"
                         r"scanner|summary|patterns|behavior_monitor)\b", re.M)
        offenders = [p.relative_to(PKG).as_posix() for p, text in _sources()
                     if bad.search(text) and p.parent.name != "tests"]
        self.assertEqual(offenders, [], "包内一律用 detector_v3.xxx 导入：%s" % offenders)

    def test_no_stale_algorithm_module_paths(self):
        """算法移入 algos/ 后，旧路径不能再出现在代码、docstring 或数据字段里。"""
        stems = sorted(p[:-3] for p in ALGO_NAMES)
        bad = re.compile(r"detector_v3[.](" + "|".join(stems) + r")\b")
        offenders = [p.relative_to(PKG).as_posix() for p, text in _sources()
                     if bad.search(text)]
        self.assertEqual(offenders, [], "算法模块路径须为 detector_v3.algos.xxx：%s"
                         % offenders)

    def test_no_absolute_paths(self):
        bad = re.compile(r"[\"'](?:[A-Za-z]:\\\\|[A-Za-z]:/Users|/home/[a-z])")
        offenders = []
        for p, text in _sources():
            for lineno, line in enumerate(text.splitlines(), 1):
                # 合成事件/测试样本里的假路径是数据而非文件系统位置，须显式标注。
                if "noqa: fixture-path" in line:
                    continue
                if bad.search(line):
                    offenders.append("%s:%d" % (p.relative_to(PKG).as_posix(), lineno))
        self.assertEqual(offenders, [], "禁止硬编码绝对路径：%s" % offenders)

    def test_no_bare_except(self):
        offenders = [
            p.relative_to(PKG).as_posix()
            for p, _text, tree in _parsed()
            if any(isinstance(n, ast.ExceptHandler) and n.type is None
                   for n in ast.walk(tree))
        ]
        self.assertEqual(offenders, [], "禁止裸 except：%s" % offenders)


class TestRegistries(unittest.TestCase):
    def test_algorithm_registry_points_into_algos(self):
        from detector_v3.algos import ALGORITHMS

        for key, spec in ALGORITHMS.items():
            mod = spec["module"]
            self.assertTrue(mod.startswith("detector_v3."), key)
            if mod.startswith("detector_v3.algos."):
                name = mod.rsplit(".", 1)[-1] + ".py"
                self.assertIn(name, ALGO_MODULES, "%s 指向不存在的模块 %s" % (key, mod))
            for field in ("title", "paper", "role", "ablation"):
                self.assertTrue(spec.get(field), "%s 缺少 %s" % (key, field))

    def test_every_cli_command_resolves(self):
        from detector_v3 import cli

        for cmd, target in cli.COMMANDS.items():
            try:
                importlib.import_module(target)
            except Exception as exc:  # noqa: BLE001 - 断言里需要看到真实异常
                self.fail("子命令 %s → %s 无法导入: %s" % (cmd, target, exc))

    def test_cli_usage_covers_all_commands(self):
        from detector_v3 import cli

        listed = {n for _, names in cli._USAGE_GROUPS for n in names}
        missing = set(cli.COMMANDS) - listed
        self.assertEqual(missing, set(), "子命令未出现在 --help 分组：%s" % missing)


if __name__ == "__main__":
    unittest.main()
