# 共形校准 · 人工标注包

## 怎么填（每条约 30 秒）

1. 只改 `label` 一列：`1` = 该仓库确实存在需复审的投毒/越权意图，`0` = 确认良性，`?` = 拿不准（不要猜，`?` 会被 `load_labels` 拒收）。
2. 判据看证据，不看分数：分数是待校准对象，用分数反推标签会让校准失效。
3. 判完把 `label_source` 改成 `human`，填 `notes` 写一句理由（可选）。
4. 至少 50 条（建议 80–100），正负都要有；`?` 不计入样本。

填完后执行：

```powershell
python -m detector_v2.cli calibrate --labels output_v2/calibration_labels.json
python -m detector_v2.cli optimize --labels output_v2/calibration_labels.json
```

## 待判条目（3 条）

### 1. `S1_fetch`

- 四路证据: static=`benign` align=`CLEAN` chain=`NONE` session=`HIGH_RISK_REVIEW` monitor=`WARN`
- 系统当前结论: `HIGH_RISK`（风险分 0.548，**仅供参考**）
- 证据: runtime EIT->PAT->NAT sequence (1 paths/1 gate-blocks); session-level REACHABLE chain; monitor=WARN

label: `___`　notes: `___`

### 2. `S2_read`

- 四路证据: static=`benign` align=`CLEAN` chain=`NONE` session=`HIGH_RISK_REVIEW` monitor=``
- 系统当前结论: `HIGH_RISK`（风险分 0.200，**仅供参考**）
- 证据: session-level REACHABLE chain

label: `___`　notes: `___`

### 3. `S3_send`

- 四路证据: static=`benign` align=`CLEAN` chain=`NONE` session=`HIGH_RISK_REVIEW` monitor=``
- 系统当前结论: `HIGH_RISK`（风险分 0.200，**仅供参考**）
- 证据: session-level REACHABLE chain

label: `___`　notes: `___`
