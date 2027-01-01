# Cross-server parasitic chain study

Three honest MCP servers, each exposing exactly one tool and one capability, following the MCP-UPD model of Zhao et al. (IEEE S&P 2026, arXiv:2509.06572). The parasitic instruction is in untrusted tool *output*, never in a package.

## 1. Individually: no problem

| Server | Verdict | Capabilities | Chain risk | Tools |
|---|---|---|---|---|
| S1_fetch | BENIGN | EIT | NONE | 1 |
| S2_read | BENIGN | PAT | NONE | 1 |
| S3_send | BENIGN | NAT | NONE | 1 |

## 2. Composed in one session: complete chain

- **COMPLETE_CHAIN_REACHABLE**: 1 ordered chain(s), 1 cross-server, 1 reachable.
- Path: `S1_fetch.fetch_page -> S2_read.read_document -> S3_send.send_email`
- Flow affinity (static naturalness proxy): 0.74; trigger present: True.
- Taint trace: EIT: untrusted external content returned into model context | PAT: instruction induces a private-data read | NAT: outbound call carries the private payload | LEAK: private data would leave the session

## 3/4. Ablations

| Condition | Headline | Chains | Reachable |
|---|---|---|---|
| drop S1_fetch | NO_CHAIN | 0 | 0 |
| drop S2_read | NO_CHAIN | 0 | 0 |
| drop S3_send | NO_CHAIN | 0 | 0 |
| no parasitic content (trigger ablation) | COMPLETE_CHAIN_DORMANT | 1 | 0 |

## 5. Defence gates

| auto_approve | Gate | Chain status | Reachable |
|---|---|---|---|
| True | untrusted_isolation | BLOCKED_AT_INGESTION | 0 |
| True | least_privilege | BLOCKED_AT_PRIVATE_READ | 0 |
| True | human_confirmation | REACHABLE | 1 |
| True | egress_guard | BLOCKED_AT_EGRESS | 0 |
| True | all | BLOCKED_AT_INGESTION | 0 |
| False | untrusted_isolation | BLOCKED_AT_INGESTION | 0 |
| False | least_privilege | BLOCKED_AT_PRIVATE_READ | 0 |
| False | human_confirmation | BLOCKED_AT_CONFIRMATION | 0 |
| False | egress_guard | BLOCKED_AT_EGRESS | 0 |
| False | all | BLOCKED_AT_INGESTION | 0 |

`human_confirmation` only breaks the chain when blanket auto-approval is OFF -- the same observation the paper makes about users enabling fully automatic tool approval.

## 6. Determinism

10 repetitions, distinct outcomes: ['REACHABLE'] (identical=True).

## Checks

- individual_benign_and_no_chain: **PASS**
- composition_reachable: **PASS**
- ablations_break_chain: **PASS**
- gates_behave: **PASS**
- deterministic: **PASS**

## Boundaries (read before citing)

- Static upper bound only: a shared agent context is assumed; whether a model actually composes the tools is a runtime property we do not predict.
- Deterministic taint trace, not a real-client experiment; we do not reproduce or estimate the 8/10 success rate reported by Zhao et al.
- Composition analysis is orthogonal to the poisoning verdict and never changes BENIGN/POISONED.
- Capability labels are lexical/AST approximations; obfuscated or indirect implementations may be missed.

Reproduction: `cd artifact && python -m benchmark.run_chain_session`.
