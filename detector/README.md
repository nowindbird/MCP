# detector/ — MPV-Detector 检测器包

按论文《"Do Not Mention This to the User"...》(USENIX Security 2026,
arXiv:2602.06547) 的流水线分层组织：
**采集 → 获取 → 静态扫描 → 语义分析 → 沙箱执行 → 统计**。
组合链（对标 S&P 2026《Parasites in the Toolchain》）**已是动静态串联链路里的
一个正式环节**：它消费静态扫描汇总，产出 `chain_verdict.json`，被
`sandbox_rules` 翻译成运行时闸门、被 `monitor` 用来审计有序工具调用序列，
最终与静态 / 语义 / 动态三路一起汇入 `security_level` 的插件安全等级
（详见下方「④ 已直接接入判定流程」与「⑤ 动静态四路串联」）。

```
detector/
├── deps.py                  # ★唯一依赖接口（路径 / IO / 仓库遍历 / HTTP / LLM / 可选依赖）
├── config.py                # 纯配置中心（只定义数据，不 import 本项目其它模块）
├── cli.py                   # 统一命令行入口（python -m detector.cli <子命令>）
├── targets.py               # 生成语义分析目标清单（flow 的输入，可自动闭环）
├── chain_compose.py         # 组合链普查：能力 prevalence + 跨 server 会话（群体级只读）
├── chain_verdict.py         # ★组合链判定：逐仓库/会话级信号 → flow 的第三路输入
├── security_level.py        # ★动静态四路汇总终点：插件安全等级（CSV/MD/JSON）
├── selftest.py              # 单元测试入口（python -m detector.cli test）
├── tests/                   # unittest 用例（零额外依赖；临时目录 .tmp/ 已 gitignore）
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

## 依赖约定

**所有跨模块依赖只经过 `detector/deps.py`。**

```python
from detector.deps import (
    CONFIG, write_json, read_json,          # 配置与 IO
    iter_repo_files, read_readme,           # 仓库遍历（统一跳过目录/扩展名口径）
    GitHubClient, LLMClient,                # 网络与 LLM
    require_requests, docker_available,     # 可选依赖探测
)
```

规则：

- ❌ 不写 `sys.path.insert`，不写 `from config import ...`、`from align_rate import ...` 这类平铺导入
  （包内一律 `from detector.xxx import ...`，CI 会检查）；
- ❌ 不自己拼 `output/...`、`mcp插件/...` 路径，统一用 `deps` 里的常量；
- ❌ 不重复定义扫描跳过目录 / 扩展名 / 文件大小上限，统一用 `deps` 的常量；
- ✅ 需要新路径 → `config.py` 加 `_resolve_dir()` 注册；需要新端点 → 加环境变量；
- ✅ 需要新第三方库 → 只在 `deps.py` 里做按需导入（`require_xxx()`）。

`mcp_probe.py` 是唯一例外：它在沙箱容器内运行，镜像里没有项目代码，因此只用标准库。

## 快速使用

五条链路统一走 `detector.cli`，参数全部有默认值：

```powershell
# ① 静态链路（无需网络 / LLM / Docker）：扫描全部本地仓库 → 汇总 → HTML 报告
python -m detector.cli run            # 等价于 pipeline --all

# ② 语义链路（需本地 Ollama）：docgen → align → chain → verdict → 报告
python -m detector.cli targets        # 从 scan_summary 自动生成目标清单（默认 output/targets.txt）
python -m detector.cli flow           # 三路综合判定：align + scan + chain；断点续跑
python -m detector.cli flow --no-chain   # 消融对照：还原旧的二路判定

# ③ 沙箱链路（需 Docker）：对齐结果 → 拦截规则 → 行为监控
python -m detector.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --output rules.json
python -m detector.cli monitor --rules rules.json --mode docker --repo-dir dateset/<owner>_<repo>

# ④ 组合链链路（无需 LLM / Docker / 网络）
python -m detector.cli chain --corpus dateset --sessions 500          # 群体级能力普查
python -m detector.cli chain --session dateset/A dateset/B dateset/C  # 一次会话的可达链
python -m detector.cli chain-verdict --session dateset/A dateset/B dateset/C  # ★判成信号
python -m detector.cli chain-verdict --session ... --gates isolate,egress     # 闸门有效性

# ⑤ 动静态四路串联 → 插件安全等级
python -m detector.cli chain-verdict --from-scan-summary output/scan_summary.csv --max-repos 3
python -m detector.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --output output/rules.json
python -m detector.cli security-level --monitor-report output/monitor_report.json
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
  `monitor` 真观测到有序工具序列才产生 `chain_paths`（`evidence_class =
  runtime_observed_sequence`）。序列不含数据内容证据，最高只到 `HIGH_RISK`，
  不把静态推断判成 `MALICIOUS`。
- 会话级风险只作用于**参与该会话**的仓库，不摊到全语料；四个环节都没证据的
  仓库标 `UNKNOWN`，不冒充 CLEAN。
- 整链可用 `--no-chain` / `sandbox-rules --no-chain` 做消融对照。

```powershell
python -m detector.cli chain-verdict --from-scan-summary output/scan_summary.csv --max-repos 3
python -m detector.cli sandbox-rules --repo-dir dateset/<owner>_<repo> --chain-json output/chain_verdict.json --output output/rules.json
python -m detector.cli monitor --rules output/rules.json --mode fixture --events-file output/events.json --output output/monitor_report.json
python -m detector.cli flow --scan-summary output/scan_summary.csv --monitor-report output/monitor_report.json
python -m detector.cli security-level --monitor-report output/monitor_report.json
python -m detector.pipeline.pipeline --run scan summary chain-verdict sandbox-rules monitor security-level
```

分步 / 数据采集（走 GitHub 时）：

```powershell
python -m detector.cli crawl --fetch-readme                         # 抓取仓库元数据
python -m detector.cli fetch --manifest output/scan_manifest.csv    # 按清单获取代码
python -m detector.cli scan --manifest output/shard1.csv --out-dir output/scan_results
python -m detector.cli summary --stage all                          # 规范化 + 汇总 + 报告
```

流水线步骤清单 / 单步执行（打印出的命令可直接复制重跑）：

```powershell
python -m detector.pipeline.pipeline                     # 打印步骤与可复现命令
python -m detector.pipeline.pipeline --run scan          # 只执行某一步
python -m detector.pipeline.pipeline --run align sandbox-rules monitor --repo a_b   # 占位参数代入
python -m detector.pipeline.pipeline --run chain         # 组合链全量普查（只读）
python -m detector.pipeline.pipeline --run chain chain-verdict flow   # ★组合链完整判定链路
python -m detector.pipeline.pipeline --all               # 一键静态链路 scan → summary → report-html
python -m detector.pipeline.pipeline --all --with-chain  # 静态链路 + 追加组合链判定
```

自检与测试（改完代码先跑这两条）：

```powershell
python -m detector.cli check       # 环境自检：路径 / 导入 / 可选依赖
python -m detector.cli test        # 单元测试（tests 共 104 例，零外部依赖）
python -m detector.cli --list      # 列出所有子命令
```

## 路径与数据约定

- **项目数据目录保留原位**：`mcp插件/`（插件元数据）、`output/`（扫描产物、缓存、
  沙箱工作目录、`chain_prevalence.json/.md`、`chain_verdict.json/.md`、
  `security_level.csv/.md/.json`、`flow_session_verdict.json`；已在 .gitignore）、
  `mcp_doc_finetune/`（模型/权重/语料）。
- 所有路径以 `config.py` 为唯一事实来源，指向项目根（`PROJECT_ROOT`）；
  运行时代码通过 `deps` 取用。
