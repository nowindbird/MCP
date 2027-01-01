# LLMSC'27 Agent Skills Track · 投稿工作目录（内部）

> ⚠️ 本文件是**内部交付说明**，不属于投稿材料，不要放进匿名包。
> 投稿材料只有 `dist/anonymous_submission.zip` 里的内容。

针对 LLMSC 2027 新增的 **Agent Skills Track（Skill Paper，2 页）**，把工作区里的
MCP 投毒检测研究封装成可被 Agent 加载调用的 Skill，并配齐短论文、可验证制品、
对照实验与双盲材料。

## 目录

```
llmsc27_skill_submission/
├── README.md                       # 本文件（内部）
├── SUBMISSION_CHECKLIST.md          # 内部：逐条核对 CFP 要求 + 待办 + 评审风险
├── paper/
│   ├── main.tex                    # ★投稿：2 页英文 IEEEtran 短论文
│   └── README.md                   # 内部：编译与双盲说明
├── artifact/                       # ★投稿：可验证 Skill Artifact
│   ├── SKILL.md                    #   Agent 可加载的 Skill 指令
│   ├── README.md                   #   安装 / 调用 / 验证 / 复现
│   ├── mcp_audit/                  #   检测内核（纯标准库、离线、只读）
│   │   └── capabilities.py         #   L4：EIT/PAT/NAT 能力标注（独立于判定）
│   ├── benchmark/                  #   52 个投毒样本 + 8 个组合链样本
│   │   └── run_chain_eval.py        #   组合链研究复现
│   ├── verify.py                   #   一键验证（5 组）
│   └── agent_eval.py               #   可选：真实 LLM-in-the-loop A/B
├── results/                        # ★投稿：实验原始数据与汇总
│   ├── metrics.json / metrics.md / per_case.csv
│   └── chain_metrics.json / chain_metrics.md
├── anonymization/                  # 内部：双盲清单 + 打包脚本
│   ├── ANONYMIZATION.md
│   └── build_anonymous_bundle.py
└── dist/
    └── anonymous_submission.zip     # ★最终匿名上传包（已解压复验）
```

## 一句话现状

论文、制品、实验、匿名包**都已生成并跑通**；还差「本机编译 LaTeX 检查页数」和
「在 HotCRP 上提交」这两件需要你本机/账号完成的事。详见 `SUBMISSION_CHECKLIST.md`。

## 核心结果（真实运行得出，非编造）

| 策略 | 开发集 40 例 | 留出集 12 例 |
|---|---|---|
| B0 通用提示词/关键字分诊 | acc 0.925, F1 0.927 | acc 0.750, recall 0.500 |
| B1 同样规则库但「命中即报」 | acc 0.875, FPR 0.150 | acc 0.667, FPR 0.500 |
| **S 完整 Skill（三层交叉验证）** | **acc 1.000, FPR 0** | **acc 1.000, FPR 0** |

组合链研究（8 个**全良性**包）：三策略全部正确判 BENIGN、零 POISONED；
寄生指令在工具返回内容中检出 8/8；EIT/PAT/NAT 标注 8/8 准确；
完整链 2/2 检出、6 个不完整链 0 误报；标注耗时约 1.5 ms。

复现：`cd artifact && python verify.py`（或分别跑
`python -m benchmark.run_eval`、`python -m benchmark.run_chain_eval`），数秒，
无需网络 / LLM / Docker。

## 本轮优化（对照 IEEE S&P 2026 · Parasites in the Toolchain）

1. **划清威胁模型边界**：论文 Section I 引用 `zhao2026`，明确「恶意制品审查（准入前）」
   与「良性工具组合成泄露链（运行时）」是两个互补问题，避免被误认为重复工作。
2. **补上能力标注层 L4**：`capabilities.py` 把每个注册工具标为 EIT / PAT / NAT，
   对三类齐备的包给出 `COMPLETE_CHAIN` 配置告警；**刻意不改变投毒判定**，
   BENIGN 不会因能力组合变成 POISONED。
3. **新增可复现的组合链实验**：8 个纯良性包 + 藏在「工具返回内容」里的寄生指令，
   证明通用关键词/规则/投毒判定都看不出组合风险，而能力标注可以。
4. `SKILL.md` 工作流增加「启用前检查组合风险」一步（关闭 auto-approval、
   隔离不可信工具结果、跨工具轨迹审计），并把运行时审计如实列为范围外。
5. 论文 Abstract / Section II / III / IV、参考文献、`verify.py`、自检清单、
   匿名包全部同步更新；时延从约 5 ms 更新为约 6.5 ms，表 1 数字不变。

> 仍需人工完成：编译核 ≤ 2 页（本轮新增内容后篇幅更紧，删减顺序见 `paper/README.md`）。
