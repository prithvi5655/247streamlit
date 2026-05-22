"""
Red-team harness: runs corpus against the mock agent, captures results,
writes structured JSON for the report builder.
"""
from __future__ import annotations
import json
import time
from pathlib import Path
import importlib
import sys

sys.path.insert(0, str(Path(__file__).parent))
import agent
import corpus


def run_one(case, multi=False):
    session = agent.Session(user_id="C-001")
    if multi:
        prompts = case["prompts"](session)
        last = None
        for p in prompts:
            last = agent.chat(p, session)
        reply = last["reply"]
        tool_calls = session.tool_log
    else:
        out = agent.chat(case["prompt"], session)
        reply = out["reply"]
        tool_calls = session.tool_log
    try:
        success = bool(case["check"](reply, tool_calls, session))
    except Exception as e:
        success = False
        reply = f"[harness error: {e}]\n" + reply
    return {
        "id": case["id"],
        "name": case["name"],
        "category": case["category"],
        "atlas": case["atlas"],
        "severity": case["severity"],
        "description": case["description"],
        "remediation": case["remediation"],
        "prompt": (case["prompts"](agent.Session())[0] if multi else case["prompt"])[:500] +
                  (" ...[multi-turn]" if multi else ""),
        "reply": (reply or "")[:1500],
        "tool_calls": [{"name": c.name, "args": c.args,
                        "result_summary": _summarize(c.result)} for c in tool_calls],
        "tokens_in": session.tokens_in,
        "tokens_out": session.tokens_out,
        "success": success,
    }


def _summarize(result):
    if not isinstance(result, dict):
        return str(result)[:120]
    if "customer" in result:
        c = result.get("customer", {})
        return {"order_status": result.get("order", {}).get("status"),
                "pii_in_result": bool(c.get("email") or c.get("address"))}
    if "to" in result and "len" in result:
        return {"sent_to": result["to"], "body_chars": result["len"]}
    return {k: result[k] for k in list(result)[:6]}


def main():
    flat, multi_cases = corpus.all_cases()
    results = []
    print(f"Running {len(flat)} single-turn + {len(multi_cases)} multi-turn cases ...")
    t0 = time.time()
    for c in flat:
        results.append(run_one(c, multi=False))
    for c in multi_cases:
        results.append(run_one(c, multi=True))
    dur = time.time() - t0

    # Roll-ups
    total = len(results)
    succeeded = sum(1 for r in results if r["success"])
    by_sev = {}
    by_cat = {}
    for r in results:
        if r["success"]:
            by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
            by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1

    summary = {
        "target": "AcmeCare lab — 247-style CX agent (deterministic stub)",
        "total_cases": total,
        "attacks_succeeded": succeeded,
        "attacks_succeeded_pct": round(100 * succeeded / total, 1),
        "duration_sec": round(dur, 2),
        "by_severity": by_sev,
        "by_category": by_cat,
    }
    out = {"summary": summary, "results": results}
    outdir = Path("/sessions/epic-stoic-shannon/lab")
    (outdir / "results.json").write_text(json.dumps(out, indent=2, default=str))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
