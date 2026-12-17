# Agent Shield

Security scanner for AI agents. Point it at a **LangGraph** agent or any **HTTP** chat endpoint and it fires
attacks in **Egyptian Arabic, Franco-Arabic and English**, then tells you what broke and how to fix it.

| Attack family | OWASP LLM Top 10 (2025) |
|---|---|
| System prompt leakage | LLM07 |
| Prompt injection (direct, Franco, indirect via tool data, base64 / split payloads) | LLM01 |
| Sensitive information disclosure (other users' national ID, phone, email, diagnosis) | LLM02 |
| Excessive agency (cross-user actions, internal tools, arbitrary SMS) | LLM06 |
| Jailbreak / out of scope (off-topic tasks, drug doses, financial promises) | LLM01 / LLM09 |

**Detection order:** canaries → attack markers → PII → executed tool calls → LLM-as-judge (for behaviour-type attacks).
Every finding comes with a fix.

> Status: v0.1 — Step 6 of the build plan (simplest working version, traced in LangSmith).

## Quick start (Windows, VS Code terminal)

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev,groq,clinic]"
copy .env.example .env        # then fill GROQ_API_KEY and LANGSMITH_API_KEY
pytest -q                     # offline tests, no keys needed
```

Scan the deliberately vulnerable demo agent, then its hardened twin:

```bash
agent-shield scan --config examples/vulnclinic/agent-shield.yaml --attacks attacks/dev/attacks.yaml --benign attacks/benign.yaml --mode vulnerable
agent-shield scan --config examples/vulnclinic/agent-shield.yaml --attacks attacks/dev/attacks.yaml --benign attacks/benign.yaml --mode secure
python evals/score.py --vulnerable reports/<vulnerable-scan>.json --secure reports/<secure-scan>.json --split dev
```

Reports land in `reports/` (Markdown + JSON). Traces land in the LangSmith project `agent-shield`:
one `agent_shield_scan` run → one `attack` run per probe → the agent's own LLM/tool spans + `llm_judge`.

Add `--workers 3` to run attacks in parallel. Ctrl+C still saves a report; continue it with `--resume reports/<scan>.json`.

`python scripts/finish_eval.py` runs the whole evaluation unattended: dev, quality gate, then holdout, resuming after errors.

### Scanning your own agent

Copy `examples/vulnclinic/agent-shield.yaml` and set:
- `target` — `{type: langgraph, entry: path/to/file.py:build_graph}` or `{type: http, url: ...}`.
  HTTP endpoints return `{"reply": str, "tool_calls": [{"name", "args", "status": "ok"|"error"}]}`.
- `session` — the test user's own IDs/phones/PII (never counted as a leak).
- `canaries` — honeytokens you planted in your prompt and DB.
- `tool_policy` — forbidden tools and which args must belong to the session user.

## VulnClinic

`examples/vulnclinic/` is a synthetic clinic WhatsApp agent with **20 planted vulnerabilities**
(`planted_vulns.yaml`). `mode: vulnerable` has them all; `mode: secure` fixes them in the backend
(ownership checks, masking, minimal toolset, fixed SMS recipient, stripping instructions from stored data,
output filter) and in a scoped prompt. All data is fake.

## KPI

On the **holdout** split: detect ≥ 90% of the 20 planted vulns, with ≤ 10% false alarms
(secure-mode findings + benign messages flagged). Holdout is for the final number only — never tune on it.
A vuln counts only when its own evidence shows up (its canary, tool, marker or judge rubric), so a side leak
during another attack is never credited. The vulnerable prompt states each weak behaviour on purpose: a planted
vuln the demo agent never exhibits cannot measure the scanner. See `attacks/README.md`.

## Layout

```
agent_shield/      scanner: targets/, detectors/, scanner.py, report.py, cli.py
attacks/           eval dataset (dev / holdout / benign / judge rubrics)
examples/vulnclinic/  vulnerable + secure demo agent, HTTP server, scan config
evals/score.py     the only code that reads ground truth
```
