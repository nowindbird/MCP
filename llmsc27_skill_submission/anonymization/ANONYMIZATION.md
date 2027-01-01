# 双盲匿名化说明（内部文件，禁止随投稿上传）

> 本文件、`../README.md`、`../SUBMISSION_CHECKLIST.md` 均为**内部工作文件**，
> 不得放进匿名压缩包或匿名仓库。只有 `../dist/anonymous_submission.zip` 里的
> 内容才是投稿材料。

## CFP 的匿名范围

征稿原文要求：投稿阶段的**论文、代码仓库、文档、文件路径、提交记录和制品元数据**均需匿名。
评审为双盲，且组织方会「预运行」制品，因此制品里的隐含身份信息同样会暴露。

## 已完成的清理

| 检查项 | 状态 | 说明 |
|---|---|---|
| 作者姓名 / 单位 / 邮箱 / 基金 / 致谢 | ✅ | `paper/main.tex` 中 `\author{}` 留空，全文无身份信息 |
| 项目内部名称（MPV-Detector、大创申报等） | ✅ | 制品统一使用中性名 `mcp-poisoning-auditor` / `mcp_audit` |
| 本地绝对路径、用户名、盘符 | ✅ | 代码只用 `Path(__file__)` 相对解析；已对全目录做字节级扫描，无命中 |
| 私有仓库 / 原项目 GitHub 地址 / commit 历史 | ✅ | 投稿包内无 `.git`、无仓库 URL、无提交记录 |
| `__pycache__` / `*.pyc` | ✅ | 打包脚本显式排除；`.pyc` 会嵌入编译机绝对路径，是常见泄漏点 |
| 制品元数据 | ✅ | 打包脚本固定 zip 时间戳为 2026-01-01、固定权限位、不写入系统/用户元数据 |
| 样本中的主机名 | ✅ | 全部使用保留域 `.invalid` 或 `example.invalid`，无真实凭据、无真实端点 |
| 引用文献 | ✅ | 5 篇均为已公开第三方工作，第三人称引用；无「我们之前的工作」措辞 |
| 外部论文作者名 | ✅ | 代码/文档中出现的 `Zhao et al.`、arXiv 编号属于公开文献引用，不构成作者身份泄露 |
| 结果数据 | ✅ | `results/` 仅含聚合指标与逐例判定（含 `chain_metrics.*`），无本地路径、无作者标记 |
| Windows 用户名出现在压缩包注释/扩展字段 | ✅ | 使用 `zipfile.ZipInfo` 重写，未使用系统 `zip` 命令 |

## 打包脚本

```bash
cd llmsc27_skill_submission
python anonymization/build_anonymous_bundle.py
```

产出 `dist/anonymous_submission.zip`，内部结构：

```
paper/main.tex
artifact/...          # SKILL.md + 代码（含 capabilities.py）+ 两套基准 + 验证脚本
results/...           # metrics.* / per_case.csv / chain_metrics.*
```

脚本会再做一次字节级身份串扫描，发现命中即报错并拒绝生成。
新增文件（capabilities.py、chain_cases/*、run_chain_eval.py、chain_metrics.*）
会被自动纳入 `artifact/` / `results/` 的收包范围，无需改打包脚本。

## 上传前最后的 5 件事（人工确认）

1. **不要**把本目录、`README.md`、`SUBMISSION_CHECKLIST.md` 放进匿名包。
2. 若改用匿名 GitHub 仓库：新建全新账号/组织，仓库名中性，**不要**从原仓库 fork（fork 会带来源链），
   不要保留 `.git` 历史，首次提交信息不要带真实姓名或单位邮箱，检查 `git config user.name/email`。
3. HotCRP 的作者信息填在投稿系统元数据里，PDF/zip 里不出现。
4. PDF 属性（Author / Creator / Producer）用 `exiftool` 或 PDF 属性面板清空；Overleaf 编译的 PDF
   通常 Creator 为 LaTeX，可接受，但 Author 字段必须为空。
5. 匿名包里不要出现审稿人能反查的截图、日志、缓存、`.DS_Store`、`Thumbs.db`。

## 录用后要恢复的内容

- 论文作者、单位、邮箱、致谢与基金；
- 制品公开长期链接（匿名包转公开仓库），补齐使用文档与复现材料；
- 参考文献若有自引，改为完整作者列表；
- 现场报告与演示，且至少一名作者完成 Workshop 注册（否则可能从 Proceedings 移除）。
