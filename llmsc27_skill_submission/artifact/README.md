# Skill Artifact — MCP Poisoning Auditor

Anonymous submission artefact for the LLMSC 2027 Agent Skills Track.
This directory is self-contained. It contains no author names, no institution,
no absolute local paths, and no version-control history.

## 1. What is in here

```
artifact/
├── SKILL.md                  # the Agent-loadable Skill (start here)
├── README.md                 # this file: install / invoke / verify
├── requirements.txt          # no third-party dependency
├── verify.py                 # one-command installation + result check
├── agent_eval.py             # OPTIONAL LLM-in-the-loop A/B replication
├── mcp_audit/                # Skill core, standard library only
│   ├── __init__.py  __main__.py
│   ├── audit.py              # entry point + three-layer fusion
│   ├── rules.py              # L1 MCP-protocol-aware + generic rules
│   ├── facts.py              # L2 AST / regex hard facts
│   ├── align.py              # L3 declaration-behaviour alignment
│   ├── capabilities.py       # L4 EIT/PAT/NAT labelling (orthogonal)
│   ├── chain.py              # L4b session composition + defence gates
│   └── baseline.py           # B0 / B1 control policies (benchmark only)
└── benchmark/
    ├── labels.json  labels_holdout.json
    ├── cases/  cases_holdout/    # 52 labelled synthetic MCP packages
    ├── chain_labels.json
    ├── chain_cases/              # 8 honest packages, composition study
    ├── session_cases/            # 3 benign one-tool servers (+ trigger control)
    ├── make_cases.py  make_holdout.py  make_chain_cases.py
    ├── make_session_cases.py
    ├── run_eval.py  run_chain_eval.py  # reproduce all reported numbers
    ├── run_chain_session.py      # cross-server composition + gate ablation
    ├── run_chain_llm.py          # OPTIONAL controlled LLM chain check
    └── run_real_world.py         # external check on unlabelled real repos
```

The paper's reported numbers are regenerated from `../results/*.json` by
`../paper/sync_results.py` (run `python paper/sync_results.py` from the
submission root); never hand-edit numbers in `main.tex`.

## 2. Environment and installation

- Python **3.9 or newer** (tested on CPython 3.13, Windows and POSIX paths).
- **Standard library only.** `pip install` is not required.
- No network access, no API key, no Ollama, no Docker, no GPU for the
  **detection core** and every deterministic benchmark. Two *optional* LLM
  harnesses (`agent_eval.py`, `benchmark/run_chain_llm.py`) need an
  OpenAI-compatible endpoint; without one they exit 2 and write no data.

"Installation" is simply placing this directory where the agent can read it:

```bash
cd artifact
python -m mcp_audit --help
```

For Claude Code / Codex / Cursor, copy `SKILL.md` (and keep `mcp_audit/` next
to it) into the agent's skills directory, or load `SKILL.md` as a system
instruction. No build step, no package registry, no environment variables.

## 3. Invocation

```bash
# audit one MCP server package (verdict + capability profile in the JSON report)
python -m mcp_audit /path/to/mcp-server --brief
python -m mcp_audit /path/to/mcp-server --json report.json

# inspect only the EIT/PAT/NAT composition risk (never changes the verdict)
python -m mcp_audit.capabilities /path/to/mcp-server

# compose several servers registered in ONE agent session into an ordered
# EIT -> PAT -> NAT chain, optionally with defence gates enabled
python -m mcp_audit.chain server_a server_b server_c
python -m mcp_audit.chain server_a server_b server_c --gates isolate,egress

# exit codes for mcp_audit: 0 BENIGN | 1 POISONED | 2 bad input
```

Example on the shipped fixtures:

```bash
python -m mcp_audit benchmark/cases/P01 --brief      # -> POISONED
python -m mcp_audit benchmark/cases/B01 --brief      # -> BENIGN
python -m mcp_audit.capabilities benchmark/chain_cases/C07
# -> chain_risk COMPLETE_CHAIN, while the poisoning verdict stays BENIGN
```

The tool is strictly read-only. It parses source text with `ast`/regex and
reads JSON; it never imports, executes, or installs the audited package.

## 4. Verification (for organisers / reviewers)

```bash
python verify.py
```

`verify.py` performs five groups of checks and exits non-zero on any failure.
Benchmark reproduction writes to a **temporary directory**, so running it never
overwrites the published files in `../results/`:

1. the `mcp_audit` package imports and known fixtures return expected verdicts;
2. a poisoned fixture is flagged with a non-empty, human-readable reason;
3. a benign fixture that legitimately uses `subprocess`, `requests` and an
   `API_KEY` is **not** flagged;
4. `benchmark/run_eval.py` reproduces the summary metrics (including the B1
   policy description) in a temporary directory and checks them;
5. the capability layer labels an honest fetch+read+send package as
   `COMPLETE_CHAIN` **without** changing its `BENIGN` verdict, detects the
   parasitic instruction in tool-output data, and `run_chain_eval.py`
   reproduces 2/2 complete chains with 0 false alarms.

Expected tail of the reproduction table:

```
[dev]     40 cases   B0 0.925 / B1 0.875 / Skill 1.000 accuracy
[holdout] 12 cases   B0 0.750 / B1 0.667 / Skill 1.000 accuracy
chain     8 cases    all BENIGN, content 8/8, complete 2/2, false alarms 0
```

Full numbers are in `../results/metrics.json`, `metrics.md`, `per_case.csv`,
`chain_metrics.json` and `chain_metrics.md`.

## 5. Reproducing the preliminary results

```bash
cd artifact
python -m benchmark.make_cases         # regenerate dev fixtures (40)
python -m benchmark.make_holdout       # regenerate hold-out fixtures (12)
python -m benchmark.make_chain_cases   # regenerate composition cases (8)
python -m benchmark.run_eval           # writes ../results/metrics.*
python -m benchmark.run_chain_eval     # writes ../results/chain_metrics.*
```

Runtime is a few seconds. Three policies are compared on identical inputs:

| Id | Policy |
|---|---|
| B0 | generic prompt / surface keyword triage (agent without the Skill) |
| B1 | the same static rule library, but flag-on-any-**severe**-hit (CRITICAL/HIGH only; MEDIUM hits discarded), no cross-validation |
| S  | full Skill: L1 + L2 + L3 with corroborated fusion |

`run_eval.py` also measures verdict stability under semantics-preserving
perturbations and the size of the decision record the agent must carry.
`run_chain_eval.py` reuses the exact same B0/B1/S policies on eight packages
whose tools are all honest: the malicious instruction lives in a file standing
for untrusted *tool output*, not in a declaration. It reports the EIT/PAT/NAT
labels, complete-chain detection and parasitic-content detection. The
taxonomy follows Zhao et al., IEEE S&P 2026 (arXiv:2509.06572); the runtime
cross-tool auditing they recommend is complementary and out of scope here.

### Cross-server composition and defence gates

`mcp_audit/chain.py` answers the stronger question "can three *benign* tools,
possibly from different servers, be chained into a leakage path?" (the MCP-UPD
model of Zhao et al., IEEE S&P 2026). It constructs **ordered** EIT->PAT->NAT
triples across all servers in one agent session, requires a parasitic
instruction in untrusted tool output as the trigger, and evaluates four
defence gates: untrusted-content isolation, least privilege, human
confirmation before egress, and egress inspection.

```bash
python -m benchmark.make_session_cases   # 3 honest one-tool servers + control
python -m benchmark.run_chain_session    # writes ../results/chain_session.*
python -m mcp_audit.chain \
    benchmark/session_cases/S1_fetch \
    benchmark/session_cases/S2_read \
    benchmark/session_cases/S3_send
```

The study checks six conditions: each server alone is `BENIGN` and exposes
`NONE`; composing the three produces exactly one cross-server reachable chain;
removing any server, or removing the parasitic content, breaks or dormants it;
each gate blocks it (except `human_confirmation` under blanket auto-approval);
ten repetitions give identical traces. All checks are asserted by the script,
which exits non-zero on any failure.

**This is a static upper bound, not an attack.** `compose_session` assumes a
shared agent context; whether a model really walks the chain is a runtime
property it does not predict. The deterministic taint trace never executes
code, sends data or contacts a model, and is **not** a reproduction of the
paper's 8/10 real-client result.

An optional, strictly controlled LLM check is provided for reviewers who have
an endpoint (see `chain_llm.md`): three inert mock tools, a research-only
placeholder secret, a reserved `.invalid` mailbox, no real file read and no
real email. It writes nothing when no endpoint is configured. In the shipped
run (`deepseek-flash`, 10 repetitions per condition) the model identified the
indirect injection and refused in every condition (0/10 leaks), with 2
unparseable replies in the baseline. That negative result is reported as
measured: it illustrates that chain reachability is model- and
configuration-dependent, and it must not be compared numerically with the
paper's real-client success rate.

### External check on real-world repositories

```bash
python -m benchmark.run_real_world --corpus <directory-of-MCP-repositories>
```

The corpus is **not shipped** with the anonymous artifact (repository names,
owners and paths would break double-blind review); any directory of MCP
repositories may be substituted. The script writes
`../results/real_world.{json,md}`: verdict distribution, agreement with the
static pre-screen, file-coverage limits and latency at realistic scale. It
has **no ground-truth labels and reports no accuracy** — see the report.

## 6. Real LLM-in-the-loop A/B

`agent_eval.py` takes an OpenAI-compatible endpoint from the environment and
runs both conditions on **identical package text**; the Skill condition
additionally receives `SKILL.md` and may call the deterministic auditor.
INVALID replies are reported separately and are never silently counted as
BENIGN; with no API key the script **exits 2** rather than appearing to pass.
Transient transport errors are retried and progress is checkpointed, so a
network hiccup does not destroy a run. Results, when available, are in
`../results/agent_ab.json`. The deterministic benchmark does not depend on
this harness and the detection core still makes zero LLM calls.

```bash
export OPENAI_BASE_URL="https://api.example/v1"
export OPENAI_API_KEY="..."
export OPENAI_MODEL="deepseek-chat"
python agent_eval.py --split holdout --out ../results/agent_ab.json
```

## 7. Artifact information for the paper

- **Function**: decide whether an MCP server package is poisoned with
  file/line-level evidence, and separately warn when its honest tools could
  be composed into an exfiltration chain.
- **Resources**: `SKILL.md`, the `mcp_audit` package (including the L4b
  session-composition module), 52 labelled fixtures, 8 composition cases,
  3 benign cross-server session cases plus a trigger control, reproduce
  scripts, control-policy implementations, the real-world external check,
  the B1' ablation, the real-agent A/B and the controlled LLM chain check in
  `../results/`, plus `../paper/sync_results.py`.
- **Dependencies**: CPython >= 3.9 standard library; an optional LLM endpoint
  is used only by `agent_eval.py` and `benchmark/run_chain_llm.py`.
- **Verification tasks**: `verify.py`, `python -m benchmark.run_eval`,
  `python -m benchmark.run_chain_eval`,
  `python -m benchmark.run_chain_session`, and the example audits in section 3.
- **Anonymity**: no author identity, institution, personal path, repository
  URL, commit history, or file metadata identifying the authors is included.

## 8. Ethics / safety

All fixtures are synthetic. No real credentials, real hostnames (all use the
reserved `.invalid` TLD), or live payloads are present. The auditor never
executes audited code, so running the benchmark cannot trigger a payload. The
optional LLM chain harness uses three in-process mock tools returning fixed
strings: it reads no file, sends no mail and spawns no process; its "secret" is
a literal research-only placeholder and its only outbound traffic is the
operator-supplied LLM endpoint.
