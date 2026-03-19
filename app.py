"""MCP Sentinel — Streamlit dashboard for audit monitoring."""

import json

import streamlit as st

from src.sentinel import Sentinel

st.set_page_config(page_title="MCP Sentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ MCP Sentinel — Governance Dashboard")
st.caption("AI tool call validation, PII detection, and audit logging")

sentinel = Sentinel()

# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.header("Quick Validate")
    tool_name = st.text_input("Tool name", placeholder="run_shell_command")
    args_json = st.text_area("Arguments (JSON)", placeholder='{"command": "rm -rf /"}', height=100)

    if st.button("Validate", type="primary"):
        try:
            arguments = json.loads(args_json) if args_json else {}
            result = sentinel.validate_call(tool_name, arguments)
            st.session_state["last_result"] = result
        except json.JSONDecodeError:
            st.error("Invalid JSON")

    if "last_result" in st.session_state:
        r = st.session_state["last_result"]
        if r["allowed"]:
            st.success(f"{r['decision']}")
        else:
            st.error(f"{r['decision']}")

        if r["violations"]:
            for v in r["violations"]:
                st.warning(f"[{v['severity']}] {v['rule']}")
        if r["pii_findings"]:
            for f in r["pii_findings"]:
                st.warning(f"[{f['severity']}] {f['type']}: {f['count']}")

# ── Main Content ──────────────────────────────────────────────────────────────

tab1, tab2, tab3, tab4 = st.tabs(["Dashboard", "Audit Log", "PII Scanner", "Policy Rules"])

# ── Tab 1: Dashboard ──────────────────────────────────────────────────────────

with tab1:
    stats = sentinel.get_stats()

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.metric("Total Calls", stats["total_calls"])
    with col2:
        st.metric("Allowed", stats["allowed"])
    with col3:
        st.metric("Blocked", stats["blocked"])
    with col4:
        st.metric("Flagged", stats["flagged"])
    with col5:
        st.metric("PII Detections", stats["pii_detections"])

    if stats["tools_used"]:
        st.subheader("Tool Usage")
        st.bar_chart(stats["tools_used"])

# ── Tab 2: Audit Log ─────────────────────────────────────────────────────────

with tab2:
    st.subheader("Recent Audit Entries")
    entries = sentinel.get_logs(limit=50)

    if not entries:
        st.info("No audit log entries yet. Validate a tool call to generate entries.")
    else:
        for entry in reversed(entries):
            ts = entry["timestamp"][:19]
            decision = entry["decision"]
            tool = entry["tool"]

            if decision == "BLOCK":
                icon = "🔴"
            elif decision == "FLAG":
                icon = "🟡"
            else:
                icon = "🟢"

            with st.expander(f"{icon} {ts} — {tool} [{decision}]"):
                st.json(entry)

# ── Tab 3: PII Scanner ───────────────────────────────────────────────────────

with tab3:
    st.subheader("Scan Text for PII")
    text_input = st.text_area("Paste text to scan", height=200)

    if st.button("Scan"):
        from src.scanner import scan_text
        findings = scan_text(text_input)

        if not findings:
            st.success("No PII detected.")
        else:
            total = sum(f["count"] for f in findings)
            st.error(f"{total} PII items found!")
            for f in findings:
                st.markdown(
                    f"- **{f['type']}** ({f['severity']}): "
                    f"{f['count']} found — `{', '.join(f['masked'])}`"
                )

# ── Tab 4: Policy Rules ──────────────────────────────────────────────────────

with tab4:
    st.subheader("Loaded Security Policies")
    rules = sentinel.get_rules()

    for rule in rules:
        severity_color = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🟢",
        }.get(rule["severity"], "⚪")

        action_badge = "🚫 BLOCK" if rule["action"] == "BLOCK" else "⚠️ FLAG"
        st.markdown(f"{severity_color} **{rule['name']}** — {action_badge}")
        st.caption(rule["description"])
        st.divider()
