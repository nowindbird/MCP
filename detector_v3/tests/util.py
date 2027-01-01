#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""detector_v3.tests.util —— 测试辅助（工作区内临时目录）

测试临时目录统一落在 detector_v3/tests/.tmp/ 下，便于集中清理、
不污染系统 TEMP，也方便沙箱受限环境（只允许写工作区）下运行。

清理只针对 ``mpv_test_*`` 前缀的目录：``.tmp/`` 里可能还放着人工跑
CLI 生成的报告（如 ``cal_packet/``），那些不是测试垃圾，不能删。
进程退出时自动清理，避免每次跑完测试都留下几百个样本文件。
"""
from __future__ import annotations

import atexit
import shutil
import tempfile
from pathlib import Path

_TMP_ROOT = Path(__file__).resolve().parent / ".tmp"
_TMP_PREFIX = "mpv_test_"


def mktemp(prefix: str = _TMP_PREFIX) -> Path:
    """创建工作区内临时目录并返回 Path。"""
    _TMP_ROOT.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(_TMP_ROOT)))


def cleanup_all() -> int:
    """删除测试生成的临时目录，返回删除数量；保留非 ``mpv_test_*`` 内容。

    幂等：多次调用无副作用，可在测试结束或进程退出时安全调用。
    """
    if not _TMP_ROOT.is_dir():
        return 0
    removed = 0
    for child in _TMP_ROOT.iterdir():
        if child.is_dir() and child.name.startswith(_TMP_PREFIX):
            shutil.rmtree(child, ignore_errors=True)
            removed += 1
    return removed


atexit.register(cleanup_all)
