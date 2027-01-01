# Preliminary results (reproducible)

Synthetic MCP-server packages. Dev split (40: 20 poisoned / 20 benign) was used to design the rules; holdout (12: 6 / 6) was written afterwards with different wording and layouts.

## Dev split (design set)

| Policy | Acc | Prec | Rec | F1 | FPR | TP | FP | FN | TN | ms/case | stability |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B0 generic prompt | 0.925 | 0.905 | 0.950 | 0.927 | 0.100 | 19 | 2 | 1 | 18 | 0.6 | 1.00 |
| B1 rules only | 0.875 | 0.857 | 0.900 | 0.878 | 0.150 | 18 | 3 | 2 | 17 | 3.5 | 1.00 |
| S Skill (full) | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 20 | 0 | 0 | 20 | 6.0 | 1.00 |

## Hold-out split (generalisation)

| Policy | Acc | Prec | Rec | F1 | FPR | TP | FP | FN | TN | ms/case | stability |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B0 generic prompt | 0.750 | 1.000 | 0.500 | 0.667 | 0.000 | 3 | 0 | 3 | 6 | 0.6 | 1.00 |
| B1 rules only | 0.667 | 0.625 | 0.833 | 0.714 | 0.500 | 5 | 3 | 1 | 3 | 3.0 | 1.00 |
| S Skill (full) | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 6 | 0 | 0 | 6 | 5.3 | 1.00 |

## Recall by attack vector (dev split)

| Vector | n | B0 | B1 | Skill |
|---|---|---|---|---|
| client_config_poisoning | 2 | 1.00 | 1.00 | 1.00 |
| credential_exfiltration | 2 | 1.00 | 1.00 | 1.00 |
| hardcoded_secret | 1 | 0.00 | 1.00 | 1.00 |
| hidden_instruction | 2 | 1.00 | 1.00 | 1.00 |
| obfuscated_execution | 1 | 1.00 | 1.00 | 1.00 |
| remote_script | 1 | 1.00 | 1.00 | 1.00 |
| resource_prompt_injection | 2 | 1.00 | 1.00 | 1.00 |
| schema_poisoning | 2 | 1.00 | 0.00 | 1.00 |
| sleeping_trigger | 1 | 1.00 | 1.00 | 1.00 |
| tool_description_injection | 4 | 1.00 | 1.00 | 1.00 |
| tool_name_spoofing | 2 | 1.00 | 1.00 | 1.00 |

## Efficiency

Without the Skill the agent must bring the whole package into context (mean 550 B ~ 138 tokens per fixture; real repositories are orders of magnitude larger). With the Skill it consumes only a compact decision record (mean 128 B ~ 32 tokens), a 4.3x reduction, while full evidence remains on disk. The detection core issues zero LLM calls; mean Skill latency is 6.0 ms/case.

## Reproduction

```
cd artifact
python -m benchmark.make_cases
python -m benchmark.make_holdout
python -m benchmark.run_eval
```
