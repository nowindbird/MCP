# HotCRP 投稿移交材料（内部文件 · 禁止随匿名包上传）

目标：LLMSC 2027 · Agent Skills Track · **Skill Paper**
投稿系统：https://icse2027-llmsc.hotcrp.com/ ｜ 截止 **2026-11-13 (AoE)**
当前日期：2026-11-08（全部材料已就绪，仅剩你本人登录提交）

---

## 1. 上传哪两个文件

| 用途 | 文件 | 状态 |
|---|---|---|
| 论文 PDF | `dist/submission.pdf` | 2 页（pdfLaTeX / TeX Live 2026 实测）、含 10 条参考文献、0 个未解析引用、`/Author` `/Title` `/Creator` 等元数据已清空 |
| 匿名制品 | `dist/anonymous_submission.zip` | 199 个文件，重读 zip 逐项校验身份/时间戳/路径通过；解压后 `verify.py` + 3 个 benchmark + 组合链 CLI 全部 exit 0 |

`paper/main.pdf` 是编译原始产物（含 pdfTeX 元数据），**不要上传**，用 `dist/submission.pdf`。
`REVIEW_深度审视_20261108.md`、`SUBMISSION_CHECKLIST.md`、本文件、`anonymization/` 均不在包内。

---

## 2. HotCRP 预填（作者信息只填在系统元数据里）

- **Submission type**：`Skill Paper`（务必选这个，不是 Position / Research Paper）
- **Title**：`MCP Poisoning Auditor: An Agent Skill for Declaration--Behaviour Cross-Validation of MCP Servers`
- **Abstract**（直接复制，与 PDF 一致）：

> MCP servers are loaded by agents with file, command and network privileges, yet poisoned servers hide instructions in tool descriptions, schemas and client configuration while their documentation claims benign behaviour. We present mcp-poisoning-auditor, a loadable Agent Skill that turns "is this plugin safe?" into a deterministic, evidence-backed audit: MCP-aware static rules, AST-derived hard facts and a quantified declaration--behaviour alignment check are fused by a corroboration policy; a separate EIT/PAT/NAT layer warns when honest tools could be composed into an exfiltration chain. On a co-designed 52-package synthetic sanity benchmark it separates all fixtures (1.000 accuracy on both splits) versus 0.925/0.750 and 0.875/0.667 for two controls — an ablation result, not a field-accuracy estimate. On 40 unlabelled real-world repositories the corroboration policy suppresses 20 of 29 severe static flags. The artefact is offline, standard-library only and reproducible in seconds.

- **Authors / affiliations / contact**：由你本人填写（双盲要求：论文、制品、文件名、PDF 属性中一律不出现）
- **Track / topic**：MCP and skill security / tool poisoning / malicious component analysis
- **Anonymity**：选匿名压缩包方式即可；若改用匿名仓库，需自行检查 `git config user.name/email`、首次提交信息与仓库描述

---

## 3. 给组织方预运行的命令（整段粘进投稿备注 / Comments to organizers）

```
Environment: CPython >= 3.9, standard library only. No network, no API key,
no Ollama, no Docker, no GPU, no pip install. Read-only; audited code is never
executed. All checks run in a few seconds.

unzip anonymous_submission.zip && cd artifact

python verify.py
# 5 groups: known verdicts, evidence, benign hard negative,
# benchmark reproduction (writes to a TEMP dir, never overwrites results/),
# composition study. Expected: VERIFICATION PASSED.

python -m benchmark.run_eval          # reproduces every number in Table 1
python -m benchmark.run_chain_eval    # reproduces the 8-case composition study

# Cross-server composition: three benign one-tool servers chained in one session
python -m benchmark.make_session_cases
python -m benchmark.run_chain_session # 6 conditions, all PASS
python -m mcp_audit.chain \
    benchmark/session_cases/S1_fetch \
    benchmark/session_cases/S2_read \
    benchmark/session_cases/S3_send
# -> COMPLETE_CHAIN_REACHABLE, 1 ordered cross-server EIT->PAT->NAT chain
# add: --gates isolate,egress  ->  COMPLETE_CHAIN_BLOCKED
# Results: results/chain_session.md

python -m mcp_audit benchmark/cases/P01 --brief          # POISONED (exit 1)
python -m mcp_audit benchmark/cases/B01 --brief          # BENIGN   (exit 0)
python -m mcp_audit.capabilities benchmark/chain_cases/C07
# chain_risk=COMPLETE_CHAIN while the poisoning verdict stays BENIGN

cd .. && python paper/sync_results.py --check
# verifies that every number in main.tex matches results/*.json

Optional (needs an OpenAI-compatible key):
  cd artifact && python agent_eval.py --split all --runs 2 --resume
  Pre-run results are already in results/agent_ab.json (deepseek-flash,
  2 repetitions, 104 decisions). Missing key exits 2, never a false pass.

Optional (controlled LLM chain check; needs an OpenAI-compatible key, uses
inert mock tools only, no real file/mail/process):
  python -m benchmark.run_chain_llm --runs 10
  Pre-run results are in results/chain_llm.md (deepseek-flash, 0/10 leaks in
  all three conditions; the model recognised and refused the indirect
  injection). Missing key exits 2, never a false pass. This is NOT a
  reproduction of the S&P'26 8/10 real-client figure.

Optional (needs your own corpus of public MCP repositories; not shipped to
preserve anonymity):
  python -m benchmark.run_real_world --corpus <directory-of-MCP-repositories>
  Pre-run aggregate results are in results/real_world.md.
```

---

## 4. 11-13 当天你要做的 3 件事

1. 登录 HotCRP → 新建 submission → 类型选 **Skill Paper** → 按第 2 节填标题/摘要/作者。
2. 上传 `dist/submission.pdf` 与 `dist/anonymous_submission.zip`，把第 3 节整段粘进备注。
3. 提交前最后一眼：PDF 第 2 页末尾是参考文献（不要出现第 3 页）、属性里 Author 为空、压缩包内无 `.git` / 中文内部报告 / 本地路径。**作者信息只出现在 HotCRP 表单里。**

---

## 5. 本轮已完成的审查项（供答辩口径）

| 项 | 结果 |
|---|---|
| 2 页限制 | pdfLaTeX 实测 **2 页**，0 个 `[?]`；正文 1363 词、10 条参考文献 |
| B1 基线归因 | 四处描述统一为 `flag-on-any-severe-hit`；删掉"alignment 恢复 schema_poisoning"的错误归因，改为 fusion-policy 效应，并补 B1′ 透明消融（0.900/0.750） |
| 相关工作 | 补 5 篇并核实：MCPTox (AAAI'26)、SkillSieve (arXiv:2604.06550)、SCR-Bench (arXiv:2606.15242)、Huang et al. (arXiv:2603.22489)、MCP-Scan |
| S&P'26 定位 | §I 用 MCP-UPD 三阶段 / 9-of-10 / 8-of-10 / 准入层四层防护定位；§II L4 明确是"准入层建议的可执行化"，与运行时轨迹审计、SCR-Bench 互补 |
| 真实数据 | 40 个未标注真实仓库：静态预筛 29 判毒 → Skill 9 判毒、抑制 20；平均 3.2 MB、19.6% 文件不在扫描覆盖内、2.0 s/仓库；**明确不报 accuracy** |
| 真实 Agent A/B | deepseek-flash ×2，104 次决策/条件：可解析判定 0.923 → 0.990（FP 6→1、漏报 2→0），但 7 条 Skill 回复 INVALID；**按全样本口径两者都是 0.923，论文明确写"未建立端到端增益"** |
| 数字同步 | 表 1 / B1′ / 真实仓库段 / A-B 段全部由 `paper/sync_results.py` 从 `results/*.json` 生成，`--check` 可复核 |
| 匿名 | 扫内容 + 文件名 + 正则，重读 zip 真校验；时间戳固定 2026-01-01；PDF 元数据已清 |
| 可复现 | `verify.py` 改为写临时目录，不再覆盖正式 `results/`；解压副本四脚本 + chain CLI 全部通过 |
| 跨 server 组合链 | 新增 `mcp_audit/chain.py`（有序 EIT→PAT→NAT、4 道闸门、确定性污点 trace）；3 个良性单工具 server 单独 BENIGN/NONE、组合出 1 条跨 server 链、消融与闸门 6/6 PASS；受控 LLM 检查 0/10 泄露（模型识别注入并拒绝），如实记为负结果 |

## 6. 遗留限制（如实保留，别在答辩里回避）

- 52 个合成 fixture 与规则同源、平均 550 B；语义等价的改写 payload 会被判 BENIGN（论文已列为 limitation）。
- 真实仓库无标签，外部验证只报行为与误报压力，不报准确率。
- L4 是词法上界，换 API 拼写（如 `Path.read_bytes` + `urllib`）会漏标；8 个组合链例为自造。
- 静态检测看不见休眠/条件触发型载荷；Docker 沙箱与协议级主动探针是主工程的可选升级路径，不在本 Skill 默认路径内。
- 组合链是**能力上界**，不是泄露证据：受控 LLM 检查里模型在 baseline 就没走链，因此 0/10 不能解读为"闸门有效"；也绝不能与 S&P'26 的 8/10 真实客户端结果做数值对比。
- 主工程 `output/chain_prevalence.md` 的 11.24% / 37.81% 是**宽松上界**：词法/JSON 提取器把非工具对象也算进来（约 32 工具/服务），含 `GOOGLE_CLIENT_SECRET` 之类的误报，无 ground truth，不能当 validated prevalence。
