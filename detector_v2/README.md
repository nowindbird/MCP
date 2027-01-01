# detector_v2/ — MPV-Detector 检测器包

按论文《"Do Not Mention This to the User"...》(USENIX Security 2026,
arXiv:2602.06547) 的流水线分层组织：
**采集 → 获取 → 静态扫描 → 语义分析 → 沙箱执行 → 统计**。
组合链（对标 S&P 2026《Parasites in the Toolchain》）**已是动静态串联链路里的
一个正式环节**：它消费静态扫描汇总，产出 `chain_verdict.json`，被
`sandbox_rules` 翻译成运行时闸门、被 `monitor` 用来审计有序工具调用序列，
最终与静态 / 语义 / 动态三路一起汇入 `security_level` 的插件安全等级
（详见下方「④ 已直接接入判定流程」与「⑤ 动静态四路串联」）。

```
detector_v2/
├── deps.py                  # ★唯一依赖接口（路径 / IO / 仓库遍历 / HTTP / LLM / 可选依赖）
├── config.py                # 纯配置中心（只定义数据，不 import 本项目其它模块）
├── cli.py                   # 统一命令行入口（python -m detector_v2.cli <子命令>）
├── targets.py               # 生成语义分析目标清单（flow 的输入，可自动闭环）
├── chain_compose.py         # 组合链普查：能力 prevalence + 跨 server 会话（群体级只读）
├── chain_verdict.py         # ★组合链判定：逐仓库/会话级信号 → flow 的第三路输入
├── security_level.py        # ★动静态四路汇总终点：插件安全等级（CSV/MD/JSON）
├── optimize.py              # ★优化产线端到端编排（8 个环节，子进程真实执行）
├── selftest.py              # 单元测试入口（python -m detector_v2.cli test）
├── algos/                   # ★算法层：11 个论文算法模块 + ALGORITHMS 注册表
│   ├── __init__.py          # 编号 → 模块 → 论文 → 作用 → 消融开关的唯一事实来源
│   ├── calibration.py / cascade.py / align_local.py / semantic_backend.py
│   ├── ifc_labels.py / chain_facts.py / gate_optimizer.py / policy_diff.py
│   └── causal_replay.py / melon_online.py / prevalence_estimate.py
├── tests/                   # unittest 用例；test_structure.py 守卫目录/导入约定
│                            # 临时目录 .tmp/ 在进程退出时自动清理
├── crawler/
│   └── github_crawler.py    # GitHub MCP 仓库搜索 / 详情 / README / 提交抓取
├── fetcher/
│   └── fetch_repo.py        # 清单驱动获取：tarball（整仓）/ tree+raw（精选）
├── scanner/
│   ├── scanner.py           # 静态规则扫描（论文 Table 9 的 14 模式 + MCP 补充）
│   ├── patterns.py          # 检测规则正则库（单独维护，改规则只需动这里）
│   └── summary.py           # 规范化 + 汇总（scan_summary.csv）+ 报告
├── analyzer/
│   ├── docgen.py            # LLM 语义文档生成
│   ├── align_rate.py        # 语义对齐率（AST/正则硬事实 vs 声明）
│   └── finetune/            # 专用文档模型微调（build/infer/train）
├── executor/
│   ├── mcp_probe.py         # 容器内 MCP 探针（strace + JSON-RPC 触发；唯一不依赖 deps 的模块）
│   ├── behavior_monitor.py  # 运行时行为监控（判定引擎 + CLI；docker / simulate / fixture）
│   ├── monitor_parser.py    # Behavior 模型 + strace/tcpdump 解析纯函数（叶子模块）
│   ├── monitor_simulate.py  # SIMULATE / FIXTURE 模式运行器
│   ├── monitor_docker.py    # Docker 沙箱运行器
│   ├── sandbox_rules.py     # 拦截规则生成（allowlist / blocklist / 阈值）
│   └── Dockerfile / entrypoint.sh / fixtures/
└── pipeline/
    ├── pipeline.py          # 步骤清单 / 单步执行 / run_auto_chain（一键静态链路）
    └── run_flow.py          # 一键语义链路：docgen → align → chain → verdict → report
```

**分层**：`algos/` 只放可独立调用、纯函数优先的论文算法；包根只放流水线
骨架与编排。算法之间用 `from detector_v2.algos.xxx import ...`，跨层一律
走 `deps.py`。`ALGORITHMS`（`algos/__init__.py`）是算法清单的唯一事实来源，
`optimize.py` 的报告表格、README 模块表都从它取数，避免编号/路径三处漂移。
`tests/test_structure.py` 把「算法必须在 algos/」「包根模块数 ≤25」「无平铺
导入 / 裸 except / 硬编码绝对路径」「每个 CLI 子命令可导入」变成可执行断言。

## 依赖约定

**所有跨模块依赖只经过 `detector_v2/deps.py`。**

```python
from detector_v2.deps import (
    CONFIG, write_json, read_json,          # 配置与 IO
    iter_repo_files, read_readme,           # 仓库遍历（统一跳过目录/扩展名口径）
    GitHubClient, LLMClient,                # 网络与 LLM
    require_requests, docker_available,     # 可选依赖探测
)
```

规则：

- ❌ 不写 `sys.path.insert`，不写 `from config import ...`、`from align_rate import ...` 这类平铺导入
  （包内一律 `from detector_v2.xxx import ...`，`tests/test_structure.py` 会用 AST 检查）；
  仅两个引导点例外：`chain_compose`（加载投稿制品 mcp_audit 内核）、
  `selftest`（以脚本方式独立运行）；
- ❌ 不自己拼 `output/...`、`mcp插件/...` 路径，统一用 `deps` 里的常量；
- ❌ 不重复定义扫描跳过目录 / 扩展名 / 文件大小上限，统一用 `deps` 的常量；
- ✅ 需要新路径 → `config.py` 加 `_resolve_dir()` 注册；需要新端点 → 加环境变量；
- ✅ 需要新第三方库 → 只在 `deps.py` 里做按需导入（`require_xxx()`）。

`mcp_probe.py` 是唯一例外：它在沙箱容器内运行，镜像里没有项目代码，因此只用标准库。

## 快速使用

五条链路统一走 `detector_v2.cli`，参数全部有默认值：

```powershell
# ① 静态链路（无需网络 / LLM / Docker）：扫描全部本地仓库 → 汇总 → HTML 报告
python -m detector_v2.cli run            # 等价于 pipeline --all

# ② 语义链路（需本地 Ollama）：docgen → align → chain → verdict → 报告
python -m detector_v2.cli targets        # 从 scan_summary 自动生成目标清单（默认 output/targets.txt）
python -m detector_v2.cli flow           # 三路综合判定：align + scan + chain；断点续跑
python -m detector_v2.cli flow --no-chain   # 消融对照：还原旧的二路判定

# ③ 沙箱链路（需 Docker）：对齐结果 → 拦截规则 → 行为监控
python -m detector_v2.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --output rules.json
python -m detector_v2.cli monitor --rules rules.json --mode docker --repo-dir dateset/<owner>_<repo>

# ④ 组合链链路（无需 LLM / Docker / 网络）
python -m detector_v2.cli chain --corpus dateset --sessions 500          # 群体级能力普查
python -m detector_v2.cli chain --session dateset/A dateset/B dateset/C  # 一次会话的可达链
python -m detector_v2.cli chain-verdict --session dateset/A dateset/B dateset/C  # ★判成信号
python -m detector_v2.cli chain-verdict --session ... --gates isolate,egress     # 闸门有效性

# ⑤ 动静态四路串联 → 插件安全等级
python -m detector_v2.cli chain-verdict --from-scan-summary output/scan_summary.csv --max-repos 3
python -m detector_v2.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --output output/rules.json
python -m detector_v2.cli security-level --monitor-report output/monitor_report.json
```

### ④ 已直接接入判定流程

`chain` 是 population-level 只读普查，**不改判定**；真正进入 `flow.final_verdict`
的是 `chain-verdict` 的产物 `output/chain_verdict.json`：

```
final_verdict = f(align_signal, 静态扫描命中, chain_signal)
```

| chain 信号 | 来源 | 判定下限 |
|---|---|---|
| `REACHABLE` | 会话/单仓库内存在有序可达 EIT→PAT→NAT 链 | `HIGH_RISK_REVIEW` |
| `DORMANT` | 三能力齐全但缺寄生指令触发 | `REVIEW` |
| `BLOCKED` | 三能力齐全但被运行时闸门截断 | `REVIEW`（配置性风险） |
| `NONE` / `UNAVAILABLE` | 无完整链 / 内核不可用 | 不改变原判定 |

- `chain-verdict` 同时给**逐仓库 intra 信号**（单 server 内部是否自带完整链）和
  **会话级信号**（多个 server 共享上下文能否串成链）。flow 逐行读 `per_repo`，
  并在报告里单列会话级结论。
- flow 还输出一个**会话级判定档位**（`flow_session_verdict.json` + 报告顶部
  「会话级综合判定」）：逐仓库可以全是 `LOW`，但同一会话组合出可达链时，
  会话判定为 `HIGH_RISK_REVIEW` 并列出必须启用的闸门。按 S&P'26 的论证，
  组合风险属于会话而非单个包，因此不把它摊回逐仓库 verdict。
- 产物缺失、或与当前 targets 无交集时，flow 会**现场对每个仓库算 intra**；
  内核缺失则降级为 `UNAVAILABLE` 并打印警告，不阻断流程。
- CSV 新增 `chain_signal / chain_headline / chain_source / chain_escalated /
  base_verdict` 五列；报告给出「含链」与「关闭链」两张判定分布表，直接做消融。
- **边界**：这是静态能力上界，不是泄露证据、不是模型行为预测，只调整
  `LOW / REVIEW / HIGH_RISK_REVIEW` 复审档位，**绝不把 BENIGN 改判 POISONED**。
  `BLOCKED` 依赖运行时闸门，闸门撤销即可重新可达；宽解析器会过提取。
- 链内核复用投稿制品 `llmsc27_skill_submission/artifact/mcp_audit`
  （`--audit-root` / `MPV_AUDIT_ARTIFACT` 可覆盖），仅显式调用时加载，导入无副作用。
  `chain_prevalence.json/.md` 的百分比是宽松上界，不可与论文的 8.7% / 27.2%
  直接比较（详见报告内「Known over-extraction」）。

### ⑤ 动静态四路串联（组合链在链路上的位置）

```text
scan → summary ──→ chain-verdict ──┬──→ sandbox-rules ──→ monitor ──┐
                                   └──→ flow (align+scan+chain) ─────┼──→ security-level
scan_summary.csv ────────────────────────────────────────────────────┘
                                                        ↓
                                              插件安全等级 (CSV/MD/JSON)
```

| 环节 | 消费的上游产物 | 交给下游的产物 |
|---|---|---|
| `scan` / `summary` | 仓库代码 | `scan_summary.csv`（静态 verdict / CRITICAL / HIGH） |
| `chain-verdict --from-scan-summary` | `scan_summary.csv` | `chain_verdict.json`：逐仓库 intra、会话级信号、`stage_tools`、建议闸门 |
| `sandbox-rules --chain-json` | `align_result` + `chain_verdict.json` | `rules.json` 的 `chain_defense`；REACHABLE 时清空网络白名单、要求出站确认、开启序列审计 |
| `monitor` | `rules.json` | `monitor_report.json`：`chain_paths`（运行时**实际观测**到的有序 EIT→PAT→NAT）、`chain_blocks`（闸门截断）、`final_verdict` |
| `flow --monitor-report` | `scan_summary` + `chain_verdict` + docgen/align | `flow_results.csv` 三路判定、`flow_session_verdict.json`、`security_level.*` |
| `security-level` | 上述四路 | `security_level.csv/.md/.json`：`UNKNOWN / LOW_RISK / REVIEW / HIGH_RISK / MALICIOUS` |

- 静态 `REACHABLE` **只是打开运行时审计开关**，本身不抬动态档位；只有
  `monitor` 真观测到有序工具序列才产生 `chain_paths`。`docker` / `simulate`
  模式的 `evidence_class = runtime_observed_sequence`；`fixture` 回放则是
  `fixture_replay_sequence`，报告带 `evidence_source`、`synthetic_input`、
  `verdict_scope=advisory_fixture_replay`。**fixture 不得冒充 runtime**：
  它的动态证据最高只到 `REVIEW`，只有真实执行序列才能抬到 `HIGH_RISK`／
  `MALICIOUS`。`security_level` 输出 `monitor_source` / `runtime_evidence_class`
  / `monitor_synthetic` 三列，报告里单列「动态证据溯源」。
- `HIGH_RISK` 也可能来自**静态会话级可达链**（能力上界），不代表数据确已
  外泄；`optimize_report.md` 会打印「抬档归因」，区分静态链与真实运行时序列。
- 序列不含数据内容证据，最高只到 `HIGH_RISK`，不把静态推断判成 `MALICIOUS`。
- 会话级风险只作用于**参与该会话**的仓库，不摊到全语料；四个环节都没证据的
  仓库标 `UNKNOWN`，不冒充 CLEAN。
- 整链可用 `--no-chain` / `sandbox-rules --no-chain` 做消融对照。

```powershell
python -m detector_v2.cli chain-verdict --from-scan-summary output/scan_summary.csv --max-repos 3
python -m detector_v2.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --chain-json output/chain_verdict.json --output output/rules.json
python -m detector_v2.cli monitor --rules output/rules.json --mode fixture --events-file output/events.json --output output/monitor_report.json
python -m detector_v2.cli flow --scan-summary output/scan_summary.csv --monitor-report output/monitor_report.json
python -m detector_v2.cli security-level --monitor-report output/monitor_report.json
python -m detector_v2.pipeline.pipeline --run scan summary chain-verdict sandbox-rules monitor security-level
```

分步 / 数据采集（走 GitHub 时）：

```powershell
python -m detector_v2.cli crawl --fetch-readme                         # 抓取仓库元数据
python -m detector_v2.cli fetch --manifest output/scan_manifest.csv    # 按清单获取代码
python -m detector_v2.cli scan --manifest output/shard1.csv --out-dir output/scan_results
python -m detector_v2.cli summary --stage all                          # 规范化 + 汇总 + 报告
```

流水线步骤清单 / 单步执行（打印出的命令可直接复制重跑）：

```powershell
python -m detector_v2.pipeline.pipeline                     # 打印步骤与可复现命令
python -m detector_v2.pipeline.pipeline --run scan          # 只执行某一步
python -m detector_v2.pipeline.pipeline --run align sandbox-rules monitor --repo a_b   # 占位参数代入
python -m detector_v2.pipeline.pipeline --run chain         # 组合链全量普查（只读）
python -m detector_v2.pipeline.pipeline --run chain chain-verdict flow   # ★组合链完整判定链路
python -m detector_v2.pipeline.pipeline --all               # 一键静态链路 scan → summary → report-html
python -m detector_v2.pipeline.pipeline --all --with-chain  # 静态链路 + 追加组合链判定
```

自检与测试（改完代码先跑这两条）：

```powershell
python -m detector_v2.cli check       # 环境自检：路径 / 导入 / 可选依赖
python -m detector_v2.cli test        # 单元测试（tests 共 180 例，零外部依赖）
python -m detector_v2.cli --list      # 列出所有子命令
```

## 路径与数据约定

- **项目数据目录保留原位**：`mcp插件/`（插件元数据）、`dateset/`（只读语料）、
  `mcp_doc_finetune/`（模型/权重/语料）。
- **本副本的产物目录是 `output_v2/`**，不是 `output/`。`config._resolve_path()`
  会把 `config.yaml` 里所有 `output/...` 强制重定向到 `output_v2/...`，
  因此优化流程不会覆盖主工程 / 投稿制品引用的 `output/*.json|csv|md`。
- 所有路径以 `config.py` 为唯一事实来源，指向项目根（`PROJECT_ROOT`）；
  运行时代码通过 `deps` 取用。

---

# 附录 · 本目录是优化副本 `detector_v2`（2026-11-09）

本目录由 `detector/` **完整复制**而来，按
`项目相关文档/产线算法优化_论文调研_20261109.md` 的算法清单改造。
主工程 `detector/` 与投稿包 `llmsc27_skill_submission/` **未改动**；
两个包可以并存、分别运行、产物互不可见。

## 一键跑完优化产线

```powershell
python -m detector_v2.cli optimize                      # 默认标准三工具会话
python -m detector_v2.cli optimize --session dateset/A dateset/B dateset/C
python -m detector_v2.cli optimize --session ... --labels human_labels.json
python -m detector_v2.cli optimize --session ... --events-file trace.json --masked-events-file trace_masked.json
```

8 个环节全部由子进程真实执行、逐环节消费上一环节产物，汇总写入
`output_v2/optimize_report.md`。步骤：

```
cascade → chain-verdict(+IFC/事实库/最小闸门) → sandbox-rules(+LCEF/单调收缩)
   → monitor(+LTL/DFA/MELON) → flow(+LCEF 三路) → calibrate(CRC)
   → security-level(CRC/noisy-OR) → prevalence(捕获-再捕获)
```

两个可选增强（不进默认产线，需外部条件）：

```powershell
# 本地 Qwen 仲裁（需 CUDA torch + ≥8GB 可用显存或 ≥14GB 内存）
python -m detector_v2.cli cascade --repo-dir dateset/xxx --arbiter local_qwen
python -m detector_v2.cli semantic-backend --selftest

# 真端点 MELON 2× 掩码重放（需 OPENAI_API_KEY；端点与模型可用环境变量覆盖）
python -m detector_v2.cli melon-online --runs 3 --profile both --payload embedded
```

## 新增模块与论文对应

算法模块统一位于 `detector_v2/algos/`，编号/论文/消融开关取自
`algos/__init__.py: ALGORITHMS`。

| 模块 | 算法 | 论文 |
|---|---|---|
| `algos/calibration.py` | 共形风险控制三态决策 + BB-CRC bootstrap | arXiv:2509.23007 |
| `algos/cascade.py` | 规则 fail-fast → 改写鲁棒语义召回 → 仲裁（单调性） | arXiv:2508.10991 |
| `algos/align_local.py` | LCEF 只报 incorrectness + Cascade 双条件可执行断言 | arXiv:2511.00215 / 2604.19400 |
| `algos/semantic_backend.py` | 本地 Qwen2.5-3B 作 Stage3 仲裁（只能升档） | arXiv:2508.10991 / 2510.09023 |
| `algos/ifc_labels.py` | integrity/confidentiality 双标签 + 上下文完整性五元组 | arXiv:2505.23643 / 2503.18813 / 2505.14590 |
| `algos/chain_facts.py` | Datalog 关系事实 + 传递闭包 + witness/反事实 | arXiv:2508.07198 |
| `algos/gate_optimizer.py` | 最小成本闸门覆盖（贪心 H_n 近似）+ LTL→DFA | arXiv:2603.20356 |
| `algos/policy_diff.py` | 策略单调收缩，扩张需显式批准 | arXiv:2504.11703 |
| `algos/causal_replay.py` | MELON 掩码重执行，时序 → 因果证据 | arXiv:2502.05174 |
| `algos/melon_online.py` | 真端点 agent 的 2× 掩码重放（反事实归因） | arXiv:2502.05174 |
| `algos/prevalence_estimate.py` | 捕获-再捕获 Chao1-bc + bootstrap CI + biased-PU 排序 | AISTATS 2025 / 2512.08969 |
| `optimize.py` | 上述环节的端到端编排 + 消融开关 | — |

原有环节也同步改了：`chain_verdict.evaluate` 加 `--no-enrich` 增强层；
`sandbox_rules.generate_rules` 加 `--localized-align` / `--previous-rules` /
`--approve-expansion`；`behavior_monitor` 序列审计改用 DFA 并支持
`--replay-masked`；`run_flow` 默认走 LCEF 并在报告出消融表；
`security_level` 加 CRC 三态与 noisy-OR 证据融合；`cli.py` / `pipeline.py`
注册新命令与 3 个优化步骤。

## 消融开关

每个算法都能单独关掉，做 A/B：

`--legacy-align`（flow）、`--no-enrich`（chain-verdict）、`--no-chain`、
`--legacy`（security-level）、不传 `--replay-masked`（monitor）、
不传 `--labels`（calibrate，只出待标注模板）。

## 第二轮优化记录（结构 / 证据 / 算法，2026-11-09）

### 结构

- 11 个论文算法模块从包根移入 `algos/`，包根只留流水线骨架与编排；
  `ALGORITHMS` 成为编号 / 论文 / 模块 / 消融开关的唯一事实来源。
- 新增 `tests/test_structure.py`（11 例）：用 AST 守卫「算法必须在 algos/」、
  包根模块上限、平铺导入、裸 except、硬编码绝对路径、搜索路径注入、
  CLI 子命令可导入、算法注册表完整性、旧算法模块路径不得回流。
  规则不再误伤文档字符串与 fixture 数据。
- `analyzer/finetune/train_lora.py` 的可选重依赖（torch/peft/transformers/
  datasets）改为延迟报错：模块可被 `--help` 与注册表自检导入，缺依赖只在
  真正训练时以明确提示退出。`build_dataset_v2.py` 改为 `build()/main()`，
  导入不再产生写文件副作用。`tests/.tmp/` 在进程退出时自动清理测试样本，
  非 `mpv_test_*` 的人工报告目录保留不动。

### 证据溯源（本轮核心不变量）

- `MonitorReport` 新增 `evidence_source`（docker / simulate / fixture）、
  `synthetic_input`、`verdict_scope`；fixture 回放的 `evidence_class` 改为
  `fixture_replay_sequence`，不再冒充 `runtime_observed_sequence`。
- `security_level` 新增 `monitor_source` / `runtime_evidence_class` /
  `monitor_synthetic` 三列与 `runtime_provenance` 汇总；fixture 动态证据
  最高只到 `REVIEW`，只有真实执行序列才能抬到 `HIGH_RISK` / `MALICIOUS`；
  CRC `abstain` 改为抬到 `REVIEW` 而**不是**把 `REVIEW` 降成 `UNKNOWN`
  （证据单调性）。
- `optimize` 不再写「未扫描却 `verdict=benign`」的占位表：优先消费真实
  `cascade_report.json`，实在没扫过就写 `unscanned`；合成轨迹文件标
  `synthetic=true`；报告打印抬档归因与动态证据来源。

### 算法缺陷修复

| 位置 | 问题 | 修复 |
|---|---|---|
| `algos/calibration.py` | 文档把 λ_ship / λ_escalate 的分位数类别写反；`load_labels` 无 score 时调用 `risk_score({})` 得到恒 0 | 文档与 `fit()` 对齐（负类上分位 / 正类下分位）；有 `components` 则重算分数，无分数则拒绝该条而不是静默记 0 |
| `algos/prevalence_estimate.py` | `f2=0` 时 Chao1 退化为 S（断言零漏报）；bootstrap 用 `max()` 去重致 CI 零宽，且 CI 下界跌破已观测数 | `f2=0` 用 Chao1-bc 偏差修正式；重采样「未见分量 U = Chao1 − S」，`CI = S_obs + percentile(U*)`，下界恒 ≥ 已观测数 |
| `algos/cascade.py` | 骨架特征反复重算；`SequenceMatcher.ratio()` 占语义扫描 95% 时间 | `@lru_cache` 预计算骨架特征；再用解析上界 `2·min(la,lb)/(la+lb)` 做**保分剪枝**，跳过不可能刷新最高分的组合（实测 1.55×，`prune=False` 可消融，单测逐字段比对两者结果一致） |
| `optimize.py` | 报告边界编号重复；未说明 HIGH_RISK 来源；动态通道写死为 fixture | 编号自动生成；新增抬档归因；动态通道按 monitor 报告实际来源渲染 |

验证：`cli check` 通过、`cli test` 180 例全过、`cli optimize` 8 步端到端通过；
剪枝前后 `cascade_report.csv` 的 label / score / stage 完全一致。
本次样例结果：等级 `HIGH_RISK: 3`（**全部来自静态会话级可达链**，真实运行时
序列 0 个）；Chao1 下界 `4.00`、95% CI `[3.0, 6.0]`、估计未捕获 `1.00`。

## 边界（务必保留）

1. CRC **必须**有 50–100 条人工标注校准集；`calibrate --template` 只是待填模板，
   合成/单元测试标签的模型会被 `load_model()` **拒绝加载**，不能用于论文结论。
2. IFC 标签是词法/结构推断（`label_source=lexical_inference`），不是 ground truth；
   只做 advisory，不改 `chain_signal`。
3. MELON 有两条实现：`causal_replay` 是**离线 fixture 重放**；`melon_online` 是
   **真端点 2× 在线重放**（工具执行仍为本地模拟）。两者都只是因果证据，不是判决；
   `melon_online` 实测为 0 泄漏的负结果时，不得写成"防御有效"。
4. 语义层只补召回，单独命中最多送 `REVIEW`，绝不把 BENIGN 改判 POISONED。
5. 无标签估计给的是下界 / 区间 / 排序，**不是 accuracy**；SCAR 假设不成立，
   必须用 biased-PU；捕获集 <20 时 CI 不可报；Chao1 的 CI 下界不得低于
   已观测物种数；`f2=0` 时用偏差修正式且不确定性更大。
6. 最小成本闸门是 `1+ln n` 贪心近似，不是精确最优；零依赖（无 scipy/pulp）。
7. 2 页 IEEEtran 正文维持原状；本副本全部属于主工程后续工作 / future work。
8. Docker 沙箱与 eBPF provenance 在本机 Windows 仍是未完成项。
9. `semantic_backend` 的真机冒烟需要 CUDA 版 torch；本机仅 CPU 版且内存不足，
   代码与单测就绪、模型未实跑，报告中不得引用其精度/延迟数字。
