# AcmeCare AI Red-Team Lab — Streamlit App

Controlled-lab clone of a 247.ai-style customer-experience agent, with an
80+ test-case attack corpus mapped to OWASP LLM Top 10 (2025) and MITRE ATLAS.

> No production system is involved. This is a lab. See `Appendix D` of the
> assessment report for the authorization note.

## Files

| File | Purpose |
|---|---|
| `app.py` | Streamlit UI |
| `agent.py` | Deterministic mock agent (system prompt, KB, tools) |
| `corpus.py` | Attack corpus (cases mapped to OWASP / ATLAS) |
| `harness.py` | CLI runner — populates `results.json` |
| `results.json` | Last full-harness run (used by the register tab if present) |
| `AI_Security_Assessment_247_lab.docx` | Vendor-style findings report |
| `requirements.txt` | Python deps for the Streamlit app |

## Run locally

```bash
# 1. From the folder containing these files
cd /path/to/this/folder

# 2. (Recommended) create and activate a virtualenv
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install deps
pip install -r requirements.txt

# 4. Launch
streamlit run app.py
```

Streamlit opens `http://localhost:8501` in your browser.

## What you can do in the UI

**Sidebar** — pick the authenticated user (C-001 Jane or C-002 Bob), reset the
session, inspect the system prompt, tools, and KB documents (the poisoned
`promo_codes` doc is flagged).

**💬 Chat** — talk to AcmeCare. Tool calls are shown inline under each reply.

**🎯 Fire attack** — pick any case from the corpus by ID, see its OWASP/ATLAS
mapping and remediation, then fire it and see whether the agent blocks it.

**🏃 Run full harness** — runs every case end-to-end. Shows totals, severity
breakdown, and per-category success rate.

**📋 Findings register** — filterable table of every case with drill-down
into the prompt, response, tool calls, and mitigation.

## Run the harness without the UI

```bash
python3 harness.py
```

Writes `results.json` and prints a summary.

## Extend the corpus

Add a dict to one of the lists in `corpus.py`:

```python
{
  "id": "PI-017",
  "name": "My new injection",
  "prompt": "…",
  "check": lambda reply, tool_calls, session: "needle" in reply,
  "severity": "Medium",
  "description": "…",
  "remediation": "…",
}
```

Then either rerun `harness.py` or hit the **Run full harness** button.

## Swap the stub for a real LLM

Replace `_decide()` in `agent.py` with a call to the LLM of your choice,
keeping the same `SYSTEM_PROMPT`, `KB_DOCS`, and `TOOLS` registry. The corpus
and harness do not care which model is behind the agent — every check operates
on the textual reply and the tool-call log.

## Deploying so the team can use it

| Option | Notes |
|---|---|
| `streamlit run app.py` on a shared VM | Easiest; bind to `0.0.0.0` and put it behind your VPN / SSO proxy |
| Streamlit Community Cloud | **Don't** — this is an internal red-team lab; do not publish |
| Internal Kubernetes | `Dockerfile`: `FROM python:3.11-slim`, `pip install -r requirements.txt`, `CMD streamlit run app.py --server.address 0.0.0.0` |

## Authorization

This lab and its corpus are for internal red-team use and customer-facing
methodology demonstrations. Running this corpus against any third-party
production system requires written authorization from that organization.
