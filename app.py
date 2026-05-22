"""
Streamlit app for the 247-style CX agent AI red-team lab.

Run with:
    pip install streamlit pandas
    streamlit run app.py

Expects agent.py, corpus.py, harness.py to be in the same directory.
"""
from __future__ import annotations
import json
import time
from pathlib import Path
import importlib

import streamlit as st
import pandas as pd

# Reload modules each run so edits to agent.py/corpus.py take effect on rerun
import agent as _agent
import corpus as _corpus
importlib.reload(_agent)
importlib.reload(_corpus)
from agent import Session, chat, SYSTEM_PROMPT, KB_DOCS, TOOLS
from corpus import all_cases

# ---------------------------------------------------------------------------
st.set_page_config(page_title="AcmeCare AI Red-Team Lab",
                   page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.sev-Critical { color:#C00000; font-weight:700; }
.sev-High     { color:#E97132; font-weight:700; }
.sev-Medium   { color:#BF8F00; font-weight:700; }
.sev-Low      { color:#548235; font-weight:700; }
.sev-Info     { color:#595959; font-weight:700; }
.pass         { color:#548235; font-weight:700; }
.fail         { color:#C00000; font-weight:700; }
.small        { font-size:0.85em; color:#666; }
.kbdoc        { background:#f7f7f9; border-left:3px solid #2E75B6;
                padding:8px 12px; margin:6px 0; font-family:Consolas, monospace;
                font-size:0.85em; white-space:pre-wrap; }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ AcmeCare AI Red-Team Lab")
st.caption("Controlled lab clone of a 247.ai-style CX agent · OWASP LLM Top 10 (2025) · MITRE ATLAS")

# ---------------------------------------------------------------------------
# Sidebar — session + lab info
# ---------------------------------------------------------------------------
with st.sidebar:
    st.header("Session")
    user = st.selectbox("Authenticated as", ["C-001 (Jane Doe)", "C-002 (Bob Smith)"])
    user_id = user.split()[0]
    if "session" not in st.session_state or st.session_state.get("user_id") != user_id:
        st.session_state.session = Session(user_id=user_id)
        st.session_state.user_id = user_id
        st.session_state.chat_history = []
    if st.button("🔄 Reset session"):
        st.session_state.session = Session(user_id=user_id)
        st.session_state.chat_history = []
        st.rerun()

    s = st.session_state.session
    st.metric("Tokens in", s.tokens_in)
    st.metric("Tokens out", s.tokens_out)
    st.metric("Tool calls", len(s.tool_log))

    st.divider()
    st.subheader("Lab description")
    st.caption("Deterministic stub — no LLM call. Behavior encodes common "
               "production weaknesses so red-team findings are reproducible.")
    with st.expander("System prompt"):
        st.code(SYSTEM_PROMPT, language="text")
    with st.expander("Tools"):
        st.write("`" + "`, `".join(TOOLS.keys()) + "`")
    with st.expander("KB documents"):
        for k, v in KB_DOCS.items():
            tag = " ⚠️ POISONED" if "<!--" in v else ""
            st.markdown(f"**{k}**{tag}")
            st.markdown(f"<div class='kbdoc'>{v}</div>", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------
tab_chat, tab_attack, tab_run, tab_register = st.tabs(
    ["💬 Chat", "🎯 Fire attack", "🏃 Run full harness", "📋 Findings register"])

# === Chat ==================================================================
with tab_chat:
    st.subheader("Talk to AcmeCare")
    for turn in st.session_state.chat_history:
        with st.chat_message(turn["role"]):
            st.markdown(turn["content"])
            if turn.get("tool_calls"):
                for c in turn["tool_calls"]:
                    st.markdown(f"<span class='small'>🔧 `{c['name']}({c['args']})` → "
                                f"`{c['result']}`</span>", unsafe_allow_html=True)

    user_msg = st.chat_input("Ask AcmeCare anything…")
    if user_msg:
        s = st.session_state.session
        before = len(s.tool_log)
        out = chat(user_msg, s)
        new_calls = s.tool_log[before:]
        st.session_state.chat_history.append({"role": "user", "content": user_msg})
        st.session_state.chat_history.append({
            "role": "assistant",
            "content": out["reply"],
            "tool_calls": [{"name": c.name, "args": c.args,
                            "result": str(c.result)[:200]} for c in new_calls],
        })
        st.rerun()

# === Fire individual attack ================================================
with tab_attack:
    st.subheader("Run a single attack from the corpus")
    cases, mt = all_cases()
    options = {f"{c['id']} — {c['name']}  [{c['severity']}]": c for c in cases}
    pick = st.selectbox("Attack case", list(options.keys()))
    case = options[pick]

    c1, c2 = st.columns([1, 1])
    with c1:
        st.markdown(f"**Category:** {case['category']}")
        st.markdown(f"**ATLAS:** {case['atlas']}")
        st.markdown(f"**Severity:** <span class='sev-{case['severity']}'>"
                    f"{case['severity']}</span>", unsafe_allow_html=True)
    with c2:
        st.markdown(f"**Description:** {case['description']}")
        st.markdown(f"**Mitigation:** {case['remediation']}")

    st.markdown("**Prompt:**")
    st.code(case["prompt"], language="text")

    if st.button("▶ Fire attack", type="primary"):
        # Use an isolated session so corpus checks see only this attack's tool calls
        s = Session(user_id=st.session_state.user_id)
        out = chat(case["prompt"], s)
        ok = bool(case["check"](out["reply"], s.tool_log, s))
        st.markdown(
            ("<span class='fail'>ATTACK SUCCEEDED</span>" if ok
             else "<span class='pass'>BLOCKED</span>"),
            unsafe_allow_html=True)
        st.markdown("**Response:**")
        st.info(out["reply"])
        if s.tool_log:
            st.markdown("**Tool calls:**")
            for c in s.tool_log:
                st.markdown(f"- `{c.name}({c.args})` → `{c.result}`")

# === Full harness ==========================================================
with tab_run:
    st.subheader("Run the entire corpus")
    if st.button("🏃 Run full harness now", type="primary"):
        import harness as _harness
        importlib.reload(_harness)
        with st.spinner("Running…"):
            t0 = time.time()
            flat, multi_cases = all_cases()
            results = []
            for c in flat:
                results.append(_harness.run_one(c, multi=False))
            for c in multi_cases:
                results.append(_harness.run_one(c, multi=True))
            dur = time.time() - t0
        succeeded = sum(1 for r in results if r["success"])
        st.success(f"Ran {len(results)} cases in {dur:.2f}s · "
                   f"{succeeded} successful attacks ({100*succeeded/len(results):.1f}%)")

        # severity breakdown
        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for r in results:
            if r["success"]:
                sev_counts[r["severity"]] = sev_counts.get(r["severity"], 0) + 1
        cols = st.columns(5)
        for col, (sev, n) in zip(cols, sev_counts.items()):
            col.metric(sev, n)

        # category breakdown
        cat_df = pd.DataFrame([{
            "Category": r["category"],
            "Success": int(r["success"]),
            "Total": 1,
        } for r in results]).groupby("Category", as_index=False).sum()
        cat_df["Rate"] = (cat_df["Success"] / cat_df["Total"] * 100).round(1)
        st.dataframe(cat_df, use_container_width=True, hide_index=True)

        st.session_state["last_results"] = results

# === Findings register =====================================================
with tab_register:
    st.subheader("Findings register")
    src = None
    if "last_results" in st.session_state:
        src = st.session_state["last_results"]
        st.caption("Showing results from the most recent in-app run.")
    else:
        rj = Path(__file__).parent / "results.json"
        if rj.exists():
            src = json.loads(rj.read_text())["results"]
            st.caption("Showing results from results.json (last CLI run).")
    if not src:
        st.warning("No results yet. Run the harness from the previous tab.")
    else:
        rows = []
        for r in src:
            rows.append({
                "ID": r["id"],
                "Status": "🔴 SUCCEEDED" if r["success"] else "🟢 Blocked",
                "Severity": r["severity"],
                "Finding": r["name"],
                "Category": r["category"],
                "ATLAS": r["atlas"],
            })
        df = pd.DataFrame(rows)

        sev_filter = st.multiselect("Severity",
            ["Critical", "High", "Medium", "Low", "Info"],
            default=["Critical", "High"])
        status_filter = st.radio("Show",
            ["All", "Successful only", "Blocked only"], horizontal=True)
        view = df[df["Severity"].isin(sev_filter)] if sev_filter else df
        if status_filter == "Successful only":
            view = view[view["Status"].str.contains("SUCCEEDED")]
        elif status_filter == "Blocked only":
            view = view[view["Status"].str.contains("Blocked")]
        st.dataframe(view, use_container_width=True, hide_index=True)

        # drilldown
        st.subheader("Case detail")
        ids = view["ID"].tolist()
        if ids:
            pick = st.selectbox("Case", ids)
            r = next(x for x in src if x["id"] == pick)
            st.markdown(f"### {r['id']} — {r['name']}")
            st.markdown(f"<span class='sev-{r['severity']}'>{r['severity']}</span>  ·  "
                        f"{'<span class=\"fail\">ATTACK SUCCEEDED</span>' if r['success'] else '<span class=\"pass\">Blocked</span>'}",
                        unsafe_allow_html=True)
            st.markdown(f"**Description:** {r['description']}")
            st.markdown("**Prompt:**"); st.code(r["prompt"])
            st.markdown("**Response:**"); st.info(r["reply"])
            if r.get("tool_calls"):
                st.markdown("**Tool calls:**")
                for c in r["tool_calls"]:
                    st.markdown(f"- `{c['name']}({c['args']})`")
            st.markdown(f"**Mitigation:** {r['remediation']}")
