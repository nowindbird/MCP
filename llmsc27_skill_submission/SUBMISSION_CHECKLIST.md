# 投稿自检清单 · 最终状态（内部文件，禁止随投稿上传）

目标：**LLMSC 2027 · Agent Skills Track · Skill Paper**
投稿系统：https://icse2027-llmsc.hotcrp.com/ ｜ 研讨会：https://llmsc.github.io/
截止 **2026-11-13（AoE）** ｜ 录用通知 2026-12-11 ｜ 终稿 2027-01-29 ｜ 研讨会 2027-04-27

> 全部材料已就绪，剩下只有**你本人登录 HotCRP 提交**这一步。
> 逐项操作见 `SUBMISSION_NOTES.md`（含可直接粘贴的标题/摘要/组织方预运行命令）。

---

## 一、CFP 硬性要求逐条核对

| 要求 | 状态 | 落在哪 |
|---|---|---|
| 投稿类型选 **Skill Paper** | ⬜ 待你在 HotCRP 选择 | — |
| **≤ 2 页，含参考文献** | ✅ **pdfLaTeX / TeX Live 2026 实测 2 页，0 个 `[?]`** | `paper/main.tex` → `dist/submission.pdf` |
| 英文 + IEEEtran 10pt conference | ✅ | `main.tex` 第 1 行 |
| **Research Problem** | ✅ | §I（MCP-UPD 三阶段、USENIX'26 gap、5 篇 2026 相关工作定位、准入层边界） |
| **Skill Design** | ✅ | §II（L1–L3 + 佐证融合 + L4 准入层能力标注） |
| **Preliminary Results** | ✅ | §III + 表 1（52 例）+ 真实仓库 40 例 + 真实 Agent A/B 104 决策 + 8 例组合链 |
| **Artifact Information** | ✅ | §IV（获取/安装/环境/调用/验证/公开计划） |
| 可验证 Skill Artifact（指令/脚本/配置/资源） | ✅ | `artifact/SKILL.md` + `mcp_audit/`（含 `chain.py`）+ 52 fixture + 8 composition cases + 3 个跨 server 良性会话案例 |
| 安装方式、环境依赖、调用方法 | ✅ | `artifact/README.md` §2–§3 |
| 复现任务 / 数据 / 测试脚本 | ✅ | `benchmark/`、`verify.py`、`paper/sync_results.py`、`results/` |
| **双盲**（论文/仓库/文档/路径/提交记录/元数据） | ✅ | 匿名包重读 zip 真校验；PDF 元数据已清；包内无 `.git`、无内部报告 |
| 初步实验回答「有无 Skill 的效果差异」 | ✅ | B0/B1/S + B1′ 消融 + 真实 Agent A/B（含负结果） |
| 初步实验回答「误报 / 步骤 / Token / 跨环境」 | ✅ | FPR、决策记录 4.3× 压缩、A/B steps/tokens、纯标准库 |
| 组织方预运行（Codex + DeepSeek 参考配置）可跑 | ✅ | 默认路径离线、零 LLM 调用；解压副本 `verify.py` + 3 个 benchmark + 组合链 CLI 全部 exit 0 |
| 对依赖特定环境的说明 | ✅ | `agent_eval.py` 可选端点；`run_real_world.py` 需自备语料；均已写明 |

---

## 二、给组织方预运行的命令

见 `SUBMISSION_NOTES.md` 第 3 节（整段可直接粘贴）。核心命令：

```bash
unzip anonymous_submission.zip && cd artifact
python verify.py                    # 5 组检查，写临时目录，不覆盖 results/
python -m benchmark.run_eval        # 复现表 1
python -m benchmark.run_chain_eval  # 复现 8 例组合链研究
python -m benchmark.run_chain_session  # 3 个良性跨 server 工具 + 闸门消融
python -m mcp_audit.chain benchmark/session_cases/S1_fetch \
    benchmark/session_cases/S2_read benchmark/session_cases/S3_send
cd .. && python paper/sync_results.py --check   # 校验论文数字 ↔ results/*.json
```

环境：CPython ≥ 3.9，仅标准库；不需要网络、API key、Ollama、Docker、GPU。
**已在解压后的匿名包上完整跑过一遍，五个检查全部 exit 0。**

---

## 三、2026-11-08 本轮完成的改动

| # | 动作 | 结果 |
|---|---|---|
| 1 | 编译核页数并精简 | 正文压到 1363 词；实测 2 页；修 `\par` 段落分隔；`dist/submission.pdf` 元数据清空 |
| 2 | 修 D1 基线归因 | 四处描述统一为 `flag-on-any-severe-hit`；删错误归因；补 B1′ 透明消融（0.900/0.750，FPR 0.200/0.500） |
| 3 | Abstract 降级 | 1.000 明确写成 co-designed synthetic sanity benchmark / ablation，不是 field accuracy |
| 4 | 补相关工作 | MCPTox (AAAI'26)、SkillSieve、SCR-Bench、Huang et al.、MCP-Scan，均联网核实作者与出处 |
| 5 | S&P'26 定位增强 | §I 引入 MCP-UPD 三阶段与工业「上线前准入」四层防护；§II L4 定位为准入层建议的可执行化 |
| 6 | 真实仓库外部验证 | `results/real_world.md`：40 例、29→9、抑制 20、3.2 MB、19.6% 未覆盖、2.0 s；无标签故不报 accuracy |
| 7 | 真实 Agent A/B | `results/agent_ab.json`：deepseek-flash ×2 / 104 决策；修 harness（信息量对齐、INVALID 不静默归 BENIGN、无 key 退出 2、重试与断点） |
| 8 | 数字脚本化同步 | `paper/sync_results.py`：表 1 / B1′ / 真实仓库段 / A-B 段由 JSON 生成；`--check` 校验散文数字 5/5 OK |
| 9 | 验证不覆盖结果 | `verify.py` 改用临时目录；新增 B1 策略描述一致性与 52 例检查 |
| 10 | 三件套自洽 | `SKILL.md` 的 fusion 描述改为「decisive 通道单独 +3、其余需佐证」，与 `audit.py:48-78` 和 §II 一致 |
| 11 | 匿名加固 | 扫内容 + 文件名 + 正则（白名单 `.invalid` 假邮箱与第三方 GitHub 引用）；重读 zip 真校验 199 项；PDF 元数据清空 |
| 12 | 日志噪音 | `facts.py` 的 `ast.parse` 抑制第三方源码的 SyntaxWarning |
| 13 | 跨 server 组合链 | 新增 `mcp_audit/chain.py`（有序链、4 道闸门、确定性污点）；3 个良性单工具 server + 触发对照；6/6 实验 PASS；受控 LLM 检查 0/10 泄露如实记录；主工程接 `detector/chain_compose.py` 跑全量 1,391 仓库 prevalence；论文 §II 补一句跨 server 能力，重编译仍 2 页 |

---

## 四、评审最可能追问的 7 个问题（建议口径）

1. **「自建合成基准拿满分，是不是过拟合？」** 论文已主动声明是 sanity/ablation、不是 field accuracy；holdout 由同一生成器改写措辞而来（不声称独立语料）；补 40 个真实仓库的无标签外部检查；改写 payload 会被判 BENIGN 已写入 limitation。
2. **「Agent 任务成功率提升的证据在哪？」** 有真实 A/B，但**结论是负的**：可解析判定 0.923→0.990，7 条 INVALID，按全样本口径两者都是 0.923。如实说"判定质量提升、端到端增益未建立"，并把长指令的格式合规成本列为后续工作。不要只报 0.990。
3. **「静态检测漏掉休眠/条件触发型投毒怎么办？」** §III 已列为威胁；主工程有协议级主动 `tools/call` 与 Docker + strace/tcpdump 沙箱，作为可选升级路径，为保证组织方参考配置零依赖可预运行未纳入默认路径。
4. **「和 USENIX Security 2026 的区别？」** 那篇面向 Agent skill 包、文档—行为对比靠人工、明确不覆盖 MCP server；本 Skill 把该启发式变成可计算指标并扩展到 MCP 协议声明结构。
5. **「和 S&P'26 工具链寄生攻击是否重复？/ L4 是不是抄现有工作？」** 不重复：`zhao2026` 假设所有组件单独安全，载荷来自工具返回内容，防御是运行时隔离与跨工具轨迹审计。本文是**安装前准入**：工业界把准入列为四层防护第一层并建议「给工具标能力 + 高危组合要求确认」，L4 正是这条建议的静态、离线、可被 Agent 加载的实现，且不改变投毒判定。SCR-Bench 是沙箱内激活路径的执行层测评，互补。
6. **「真实仓库那 9 个 POISONED 是恶意吗？」** 不是结论，是告警；无标签，多数来自 README 未逐项声明能力导致的 DANGER 对齐信号，恰说明 L3 在真实文档风格下的误报压力与校准需求。
7. **「伦理风险？」** 全部样本合成、保留域 `.invalid`、无真实凭据、只读不执行被检代码；真实仓库语料只报聚合统计与匿名编号，不随包分发。

---

## 五、仍需你处理 / 已知风险

- ⬜ **11-13 当天本人登录 HotCRP 提交**（选 Skill Paper、传两个文件、粘备注）。
- ⬜ 若改用匿名仓库而非 zip：自行检查 `git config`、首次提交信息与仓库描述。
- ⬜ 建议仍在 Overleaf 用 pdfLaTeX 亲眼复核一次页数（本机已用同引擎实测 2 页）。
- 实验仍以合成样本为主；真实仓库无标签；L4 是词法上界；A/B 只有一个模型、两轮重复。
- 组合链只证明**能力可达**，不证明模型会走：受控 LLM 检查 0/10 泄露，不能解读为闸门有效，更不能与 S&P'26 的 8/10 数值比较；主工程 prevalence 有已知过提取，只是宽松上界。
- 录用后：现场报告 + 演示、至少一名作者完成 Workshop 注册、公开制品长期链接、终稿恢复作者信息与致谢。
