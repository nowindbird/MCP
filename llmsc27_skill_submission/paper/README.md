# Skill Paper（短论文）说明

投稿类型：**Skill Paper，不超过 2 页（含参考文献），英文，IEEE Conference Proceedings Format**。

## 文件

- `main.tex` — 唯一投稿源文件，`\documentclass[10pt,conference]{IEEEtran}`，四个必需章节齐全。
- `main.pdf` — 编译产物（含 pdfTeX 元数据，**不要直接投稿**）。
- `sync_results.py` — 从 `../results/*.json` 重生成论文中所有实验数字。
- `../dist/submission.pdf` — **正式投稿 PDF**（元数据已清空）。

## 编译与页数（已实测）

本机没有安装 LaTeX（`pdflatex` / `xelatex` / `tectonic` 均不可用），但已用
**pdfLaTeX / TeX Live 2026**（与 Overleaf 同引擎）编译 `main.tex` 并实测：

```
PAGES: 2        正文 1363 词       未解析引用 [?]: 0
```

正文 10 条参考文献、1 个 7×7 表格、四个必需章节齐全。若你在 Overleaf 复核：
新建项目 → 编译器选 pdfLaTeX → 上传 `main.tex` → 确认输出为 2 页。
改动后请重新编译并用 `sync_results.py` 同步数字。

## 数字从哪里来（**不要手改数字**）

`main.tex` 中所有实验数字位于 `AUTOGEN:*` 标记块内，由脚本生成：

```bash
cd llmsc27_skill_submission
python paper/sync_results.py            # 重新生成表 1、B1′ 消融、真实仓库段、Agent A/B 段
python paper/sync_results.py --check    # 只校验，不写文件
```

数据来源：`../results/metrics.json`（`benchmark/run_eval.py`）、
`chain_metrics.json`（`run_chain_eval.py`）、`real_world.json`（`run_real_world.py`）、
`agent_ab.json`（`agent_eval.py`）。脚本还会现场计算 B1′ 消融并写
`baseline_ablation.json` 与 `derived_numbers.md`。
散文中的少量硬编码数字（0.925/0.750 等）由 `--check` 逐项核对。

`verify.py` 现在把 benchmark 输出写到临时目录，**不会覆盖 `results/`**。

## 双盲处理（已做）

- `\author{}` 留空，无单位、无致谢、无基金、无邮箱；
- 正文不出现作者身份、机构、项目内部名称、本地路径、私有仓库地址；
- 10 条参考文献均为已公开的第三方工作，按第三人称引用（其中 5 条本轮联网核实）；
- 匿名包由 `anonymization/build_anonymous_bundle.py` 重建并**重读 zip 真校验**；
- PDF 的 `/Author` `/Title` `/Creator` `/Producer` 等元数据已在 `dist/submission.pdf` 清空。

## 四个必需章节的对应

| CFP 要求 | 本文位置 |
|---|---|
| Research Problem | §I：描述通道即指令通道；USENIX'26 未覆盖 MCP；MCPTox/SkillSieve/MCP-Scan/SCR-Bench 定位；S&P'26 的 MCP-UPD 三阶段与「上线前准入」四层防护；研究问题 |
| Skill Design | §II：L1 协议规则 / L2 AST 硬事实 / L3 声明—行为对齐 + 佐证融合；L4 EIT/PAT/NAT 准入层能力标注，独立于判定 |
| Preliminary Results | §III + 表 1：52 例 dev/holdout、B0/B1/S、B1′ 透明消融、40 个真实仓库外部检查、真实 Agent A/B（含负结果）、8 例组合链、有效性威胁 |
| Artifact Information | §IV：获取、安装、环境、调用、验证任务、复现命令、匿名性、录用后公开计划 |

## 本轮内容变更要点

- Abstract 把 1.000 降级为 co-designed synthetic sanity benchmark 的消融结果；
- 删掉「alignment workflow 恢复 schema_poisoning」的错误归因，改为 fusion-policy 效应并补 B1′ 消融；
- B1 策略在论文 / README / run_eval / metrics.json 四处统一为 `flag-on-any-severe-hit`；
- 补 5 篇 2026 年直接相关工作并各加定位句；
- 用 S&P'26 原始口径（MCP-UPD、9/10、8/10、准入层）强化 L4 的现实动机与边界；
- 新增真实仓库外部检查与真实 Agent A/B，均如实报告负向结论。
