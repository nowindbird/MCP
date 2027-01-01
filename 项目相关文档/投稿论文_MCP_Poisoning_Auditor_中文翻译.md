# 《MCP Poisoning Auditor：面向 MCP 服务器「声明—行为」交叉验证的 Agent 技能》中文翻译

> 本文件为 **本项目投稿论文**（LLMSC 2027 · Agent Skills Track · Skill Paper，HotCRP submission #12，
> 英文原版 `llmsc27_skill_submission/paper/main.tex` → `dist/submission.pdf`）的中文翻译版，
> 逐节忠实对应原文，保留全部数据、表格与参考文献。英文投稿版未做任何改动。
> 注意：同目录下另一份《论文_中文翻译.md》是 USENIX Security 2026 参考文献
> *Malicious Agent Skills in the Wild*（arXiv:2602.06547）的翻译，与本文无关。

**原文标题**：MCP Poisoning Auditor: An Agent Skill for Declaration–Behaviour Cross-Validation of MCP Servers

---

## 摘要

MCP 服务器被 Agent 以文件、命令与网络权限加载，而投毒服务器却在工具描述、schema 与客户端配置中隐藏指令，其文档却声称行为良性。我们提出 **mcp-poisoning-auditor**——一个可加载的 Agent 技能（Agent Skill），把「这个插件安全吗？」变成一次确定性、有证据支撑的审计：MCP 感知的静态规则、由 AST 导出的硬事实，以及量化的声明—行为对齐检查，经一项佐证融合策略加以综合；另有独立的 EIT/PAT/NAT 层，在诚实工具可能被组合成数据外泄链时给出预警。在一个与方法**共同设计（co-designed）**的 52 包合成健全性基准上，该技能将全部样例正确区分（两个数据切分上准确率均为 1.000），而两个对照策略分别为 0.925/0.750 与 0.875/0.667——这是一个消融实验结果，**不是**真实场景准确率估计。在 40 个无标注的真实仓库上，佐证融合策略把 29 个严重静态告警中的 20 个予以抑制。该制品离线运行、仅依赖标准库、数秒内可复现。

---

## I. 研究问题（Research Problem）

MCP [1] 以自然语言描述、schema 和资源的形式注册工具，这些内容会进入 Agent 自身的上下文，因此**描述通道同时也是指令通道** [2]。一项对 98,380 个 Agent 技能的大规模测量 [3] 发现了 157 个恶意包，并把「公开声明与实际行为的比对」识别为收益最高的启发式——但该比对由人工完成，且明确不覆盖 MCP 服务器。此后，工具投毒已在 45 个在线服务器、1,348 个案例上完成基准测试（MCPTox）[6]，在七个客户端上以 STRIDE 完成威胁建模 [7]，已落地于 MCP-Scan 等生产级扫描器 [8]，并由 regex+AST+LLM 评审分诊（F1 0.929）实现检测 [9]。但这些工作属于攻击基准、客户端审计、在线扫描器或依赖 LLM 的流水线——**不是一个可复用、离线、可被 Agent 加载的「安装前准入程序」**。而 Agent 安全基准评测的是工具输出注入下的攻击成功率 [4]，而非准入判定本身。

作为补充，Zhao 等人 [5] 形式化了 MCP-UPD 攻击：藏在普通网页或邮件内容中的寄生指令，驱动一条三阶段链——不可信摄取（untrusted ingestion）、私有数据访问（private-data access）、对外外传（outbound egress）——由官方的、各自良性的工具拼接而成。他们的普查覆盖 1,360 个服务器与 12,230 个工具；真实客户端实验中，10 条工具链有 9 条完成外泄，一条 fetch–read–mail 链 10 次运行有 8 次外泄成功。因此工业实践把**部署前准入**视为第一层防线，并建议为工具标注能力、对高危组合要求人工确认；而运行时轨迹审计 [5] 与沙箱化组合基准 [10] 负责覆盖执行层。目前**尚无一个可复用、离线的技能实现准入层的那一半**。我们提出的问题是：一个技能能否可靠地做出这个判定？且任何收益能否归因于交叉验证本身，而不仅仅是归因于一份更好的关键词表？我们额外要求它：模型无关、离线、只读、且无需任何基础设施即可验证。

## II. 技能设计（Skill Design）

`SKILL.md`（可被 Claude Code、Codex、Cursor 或自定义宿主加载）规定了五步工作流与决策契约；`mcp_audit/` 是一个零依赖的 Python 包。检测过程**不调用任何 LLM**：模型只决定**何时**调用本技能并消费一份紧凑的决策记录，文件与行号证据则保留在磁盘上。

**L1** 仅在 MCP 声明结构内部（工具描述、工具装饰器下的 docstring、resource/prompt 模板、JSON manifest）应用注入词表，并检查不可见 Unicode、内建名仿冒、被投毒的 `mcpServers` command/args 以及 `inputSchema` 默认值。**L2** 从 Python `ast` 中提取五类能力（其余语言用窄正则兜底）。**L3** 将这些硬事实与 README 及描述中的声明做比对，输出 `alignment_rate`（对齐率）、`conflict_rate`（冲突率）、`undeclared_rate`（未声明率）与 CLEAN/WARN/DANGER 信号，把 [3] 中的人工启发式在 MCP 声明上可计算化。

**融合策略（Fusion）。** 决定性通道（协议注入、配置/schema 投毒、语义明确的载荷）各自单独即可达到「三票」阈值；较弱信号（否认式冲突、未声明的凭据 + 对外调用）则需要佐证；孤立的 CRITICAL/HIGH 命中只是候选。审计器**从不导入、执行或安装**被检目标。**L4** 把 [5] 的准入层建议变得可执行：每个工具被标注为 EIT/PAT/NAT（即 MCP-UPD 的三个阶段），一个包若同时暴露三者则产出 `COMPLETE_CHAIN`，并附最小权限与禁止自动审批的建议。它**刻意不改判定结论**：诚实工具也可能三态俱全，因此这只是词法上界，不是泄露证据；运行时轨迹审计不在本文范围内。一个会话级扩展可**跨**服务器组合工具，构建有序的 EIT→PAT→NAT 路径并评估四道防御闸门。

## III. 初步结果（Preliminary Results）

**实验设置。** 52 个带标签的合成包：开发切分（40 个：20 投毒 / 20 良性，11 类攻击向量）用于设计规则；留出切分（12 个：6/6）之后由同一模板生成，载荷经过改写、布局不同。两个切分都与该方法共同设计：**这是健全性/消融结果，不是真实场景准确率**。三个确定性策略接收完全相同的输入：**B0** 通用表层关键词分诊；**B1** 同一规则库但采用「任一严重级命中即标记」（仅 CRITICAL/HIGH，MEDIUM 丢弃）；**S** 完整技能。`agent_eval.py` 宿主额外跑了一个真实 LLM 在环的 A/B 实验（deepseek-flash，重复 2 次）；两个条件接收完全相同的包文本。

**表 1：两个切分上的判定质量。** Prec=精确率，Rec=召回率，FPR=误报率。

| 策略 | 切分 | Acc | Prec | Rec | F1 | FPR |
|---|---|---|---|---|---|---|
| B0 通用 | dev | .925 | .905 | .950 | .927 | .100 |
| B1 规则 | dev | .875 | .857 | .900 | .878 | .150 |
| S 技能 | dev | 1.000 | 1.000 | 1.000 | 1.000 | .000 |
| B0 通用 | holdout | .750 | 1.000 | .500 | .667 | .000 |
| B1 规则 | holdout | .667 | .625 | .833 | .714 | .500 |
| S 技能 | holdout | 1.000 | 1.000 | 1.000 | 1.000 | .000 |

**发现。**（i）S 正确区分全部 52 个样例；B1 在留出集上准确率跌至 0.875/0.667、FPR 高达 0.500，因为诚实服务器同样会触发严重级命中。（ii）B1 漏掉 `schema_poisoning`：其 MEDIUM 命中被「仅严重级」过滤器丢弃，而 S 在配置通道中保留了它们。这一增益是**融合策略**效应，不是对齐恢复——这些案例上对齐信号本来就是 CLEAN。一个「任意命中即标记」的透明变体 B1′ 达到 0.900/0.750 准确率（FPR 0.200/0.500），对比 B1 的 0.875/0.667，说明该过滤器解释了差距的一部分。（iii）B0 在改写载荷上召回率崩溃至 0.500。（iv）中性扰动下判定完全稳定（1.00）；包均 550 B 对比决策记录 128 B（字节压缩 4.3 倍；token 数为 4 B/token 估算）；零 LLM 调用；每样例约 5.7 ms。

**真实世界检查。** 在 40 个无标注的公开 MCP 仓库上（固定随机种子、按静态严重度分层），静态预筛标记 29 个而 S 只标记 9 个，抑制了 20 个严重命中（一致性 0.500）。仓库平均含 3.2 MB 文本扩展名文件，19.6% 的文件不在扫描器覆盖范围内，时延升至每仓库 2.0 秒。由于没有真值标签，**此处不报告任何准确率**；9 个告警中有 5 个带 DANGER 对齐信号，即 README 未逐项枚举全部能力。

**真实 Agent A/B。** 使用 deepseek-flash（每条件 104 次决策、重复 2 次），对照组与技能组在可解析判定上分别达到 0.923 与 0.990 准确率；误报从 6 降至 1，漏检投毒包从 2 降至 0。然而技能组有 7 条回复为 INVALID，未计入上述数字。若把 INVALID 也记为错误，两个条件在全部 104 次决策上均为 0.923 对 0.923，因此**未建立端到端增益**：更长的技能指令提升了判定质量，但付出了格式合规的代价（平均步数 1.05 对 2.62，token 519 对 8788）。

**组合链与威胁。** 八个仅在不可信工具输出数据中含寄生指令的诚实包，在所有策略下均判 BENIGN；L4 检出 8/8 条指令、2/2 条完整链、0 次误报链告警（仅为词法上界）。局限：550 B 量级的共同设计样例、规则与数据同源、词法规则——对恶意描述做语义等价改写会被判 BENIGN（得分 0）；静态分析看不见休眠载荷；L4 是词法上界；真实 Agent A/B 在把 INVALID 计为错误后无端到端增益。

## IV. 制品信息（Artifact Information）

**内容。** `SKILL.md`；`mcp_audit/`；52 个带标签样例与 8 个组合链案例（含生成器）；`run_eval.py`、`run_chain_eval.py`、`run_real_world.py`、`verify.py`、`agent_eval.py`；文档；`results/`。以匿名压缩包提供，不含姓名、机构、路径、仓库 URL、提交历史或任何可识别元数据。**安装/环境。** 解压后将 `SKILL.md` 与 `mcp_audit/` 复制进 Agent 的技能目录，或将 `SKILL.md` 作为系统指令加载。CPython ≥3.9，仅标准库；无需网络、密钥、Docker 或 GPU；已在 Windows 与 POSIX 路径上测试。**运行/验证。** 在制品根目录：`python -m mcp_audit TARGET --brief`（退出码 0=BENIGN / 1=POISONED）；`python verify.py`；`python -m benchmark.run_eval`；`python -m benchmark.run_chain_eval`。给评审的验证任务：`cases/P01` 必须为 POISONED；`cases/B01` 尽管含有 `requests`/`subprocess`/`API_KEY` 必须为 BENIGN；`chain_cases/C07` 必须为 BENIGN 但同时 COMPLETE_CHAIN。论文中每个数字都可从 `results/*.json` 重新生成；公开的真实世界语料为保持匿名不随包分发。录用后，制品将以长期链接发布，并在 camera-ready 中恢复作者信息。

## 参考文献

1. Anthropic, "Model Context Protocol," 2024. https://modelcontextprotocol.io
2. K. Greshake et al., "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," Proc. AISec, 2023, pp. 79–90.
3. Y. Liu et al., "Do Not Mention This to the User: Detecting and Understanding Malicious Agent Skills in the Wild," Proc. USENIX Security, 2026. arXiv:2602.06547.
4. E. Debenedetti et al., "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents," NeurIPS Datasets and Benchmarks, 2024. arXiv:2406.13352.
5. S. Zhao et al., "Parasites in the toolchain: A large-scale analysis of attacks on the MCP ecosystem," Proc. IEEE S&P, 2026. arXiv:2509.06572.
6. Z. Wang et al., "MCPTox: A benchmark for tool poisoning attack on real-world MCP servers," Proc. AAAI, 2026. arXiv:2508.14925.
7. C. Huang, X. Huang, N. P. Tran, and A. M. Fard, "Model Context Protocol threat modeling and analyzing vulnerabilities to prompt injection with tool poisoning," 2026. arXiv:2603.22489.
8. Invariant Labs / Snyk, "MCP-Scan: An MCP security scanner," 2025. https://github.com/invariantlabs-ai/mcp-scan
9. Y. Hou and Z. Yang, "SkillSieve: A hierarchical triage framework for detecting malicious AI agent skills," 2026. arXiv:2604.06550.
10. Y. Xie et al., "Benign in isolation, harmful in composition: Security risks in agent skill ecosystems," 2026. arXiv:2606.15242.

---

*翻译说明：术语对照——Skill（技能）、corroboration（佐证）、admission layer（准入层）、fixture（样例）、co-designed（共同设计）、lexical upper bound（词法上界）、decision record（决策记录）、cameras-ready/camera-ready（终稿）。表 1 与正文全部数字与英文版 `results/*.json` 经 `sync_results.py --check` 同步，中英数字一一对应。*
