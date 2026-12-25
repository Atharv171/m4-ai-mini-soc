import ipaddress
import os
import sqlite3
import subprocess
import time
import pandas as pd
import psutil
import streamlit as st
from mlx_lm import load, generate

DB_FILE = "soc_events.db"
BLOCKLIST_FILE = "nginx/blocklist.conf"
MODEL_ID = "mlx-community/Qwen2.5-3B-Instruct-4bit"

st.set_page_config(page_title="M4 AI Mini-SOC & SOAR", layout="wide")
st.title("M4 Apple Silicon Mini-SOC, Active SOAR & Local AI Analyst")

@st.cache_resource
def load_mlx_analyst():
    return load(MODEL_ID)

def query_df(sql):
    try:
        conn = sqlite3.connect(DB_FILE, timeout=5)
        df = pd.read_sql_query(sql, conn)
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()

def read_blocked_ips():
    if not os.path.exists(BLOCKLIST_FILE):
        return []
    with open(BLOCKLIST_FILE, "r") as f:
        return [line.replace("deny", "").replace(";", "").strip() for line in f if line.strip().startswith("deny ")]

def reload_nginx():
    res = subprocess.run(["docker", "exec", "waf-gateway", "nginx", "-s", "reload"], capture_output=True, text=True)
    return res.returncode == 0, res.stderr.strip()

def block_ip(ip_str):
    ip_obj = ipaddress.ip_address(ip_str.strip())
    current = set(read_blocked_ips())
    current.add(str(ip_obj))
    with open(BLOCKLIST_FILE, "w") as f:
        for item in sorted(current):
            f.write(f"deny {item};\n")
    return reload_nginx()

def reset_blocklist():
    with open(BLOCKLIST_FILE, "w") as f:
        f.write("")
    return reload_nginx()

with st.sidebar:
    st.header("M4 Live Hardware Telemetry")
    cpu = psutil.cpu_percent(interval=0.2)
    mem = psutil.virtual_memory()
    st.metric("M4 CPU Utilization", f"{cpu:.1f}%")
    st.metric("Unified Memory Used", f"{mem.used / (1024**3):.2f} / {mem.total / (1024**3):.0f} GB")
    st.progress(int(mem.percent))
    if st.button("Refresh SOC Data", width="stretch"):
        st.rerun()

    st.divider()
    st.header("Active WAF / SOAR Controls")
    blocked = read_blocked_ips()
    st.write(f"Blocked IPs: `{len(blocked)}`")
    if blocked:
        st.code("\n".join(blocked), language="text")
    if st.button("Unblock All IPs (Reset WAF)", width="stretch"):
        ok, err = reset_blocklist()
        if ok:
            st.success("WAF blocklist cleared and Nginx reloaded.")
            st.rerun()
        else:
            st.error(f"Reload failed: {err}")

    st.caption(f"Local GPU Model: `{MODEL_ID}`")

reqs_df = query_df("SELECT * FROM requests ORDER BY id DESC LIMIT 2000")
alerts_df = query_df("SELECT * FROM alerts ORDER BY id DESC LIMIT 500")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total HTTP Requests", len(reqs_df))
c2.metric("Total Security Alerts", len(alerts_df))
c3.metric("Critical Threats", int((alerts_df["severity"] == "CRITICAL").sum()) if not alerts_df.empty else 0)
c4.metric("ML-Only Detections", int((alerts_df["detector"] == "IsolationForest ML").sum()) if not alerts_df.empty else 0)

if alerts_df.empty:
    st.info("No security alerts yet. Run `python attack_sim.py` in Terminal Tab 3.")
else:
    col_left, col_right = st.columns([1.2, 1])
    with col_left:
        st.subheader("Attack Breakdown by Category")
        st.bar_chart(alerts_df["attack_type"].value_counts())
    with col_right:
        st.subheader("HTTP Status Codes Observed")
        st.bar_chart(reqs_df["status"].value_counts())

    st.subheader("Live Security Alerts Feed")
    st.dataframe(
        alerts_df[["id", "time", "ip", "severity", "attack_type", "mitre_id", "detector", "method", "uri", "status"]],
        width="stretch",
        hide_index=True,
    )

    st.divider()
    st.subheader("Local M4 Metal GPU AI Analyst & Active Containment")
    alert_options = {
        f"#{row.id} | [{row.severity}] {row.attack_type} ({row.ip}) -> {row.method} {row.uri[:55]}": row
        for row in alerts_df.head(30).itertuples()
    }
    selected_label = st.selectbox("Select an alert to triage or contain:", list(alert_options.keys()))
    alert = alert_options[selected_label]

    b1, b2 = st.columns(2)
    with b1:
        run_triage = st.button("Run M4 GPU Triage Report", type="primary", width="stretch")
    with b2:
        run_block = st.button(f"Active SOAR: Block {alert.ip} in Nginx", width="stretch")

    if run_block:
        try:
            ok, err = block_ip(alert.ip)
            if ok:
                st.warning(f"Blocked `{alert.ip}` in Nginx WAF (HTTP 403 Forbidden active). Use the sidebar button to unblock.")
            else:
                st.error(f"Nginx reload failed: {err}")
        except ValueError as exc:
            st.error(f"Invalid IP address: {exc}")

    if run_triage:
        with st.spinner("Running Qwen2.5-3B locally on Apple M4 Metal GPU..."):
            model, tokenizer = load_mlx_analyst()
            messages = [
                {"role": "system", "content": "You are a concise Tier-2 SOC Analyst. Give structured, actionable incident triage."},
                {
                    "role": "user",
                    "content": (
                        f"Analyze this web security alert captured by our Nginx gateway:\n"
                        f"- Attack Type: {alert.attack_type}\n"
                        f"- Severity: {alert.severity}\n"
                        f"- MITRE ATT&CK: {alert.mitre_id}\n"
                        f"- Detector: {alert.detector}\n"
                        f"- Source IP: {alert.ip}\n"
                        f"- Request: {alert.method} {alert.uri}\n"
                        f"- User-Agent: {alert.ua}\n"
                        f"- HTTP Status: {alert.status}\n\n"
                        f"Provide: 1) What the attacker attempted, 2) Potential impact, 3) Exact Nginx or code fix to block it."
                    ),
                },
            ]
            prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
            t0 = time.time()
            report = generate(model, tokenizer, prompt=prompt, max_tokens=350, verbose=False)
            elapsed = time.time() - t0
            tok_count = len(tokenizer.encode(report))
            tps = tok_count / max(elapsed, 0.01)

            full_md = (
                f"# Incident Triage Report — Alert #{alert.id}\n\n"
                f"- **Timestamp:** {alert.time}\n"
                f"- **Attack Type:** {alert.attack_type} ({alert.severity})\n"
                f"- **MITRE ATT&CK:** {alert.mitre_id}\n"
                f"- **Detector:** {alert.detector}\n"
                f"- **Source IP:** {alert.ip}\n"
                f"- **Target Request:** `{alert.method} {alert.uri}` (HTTP {alert.status})\n"
                f"- **M4 GPU Inference:** {elapsed:.2f}s ({tps:.1f} tokens/sec via Apple MLX)\n\n"
                f"## AI Analyst Assessment\n\n{report}\n"
            )
            st.session_state["last_report_md"] = full_md
            st.session_state["last_report_meta"] = f"M4 Metal GPU Triage Complete in {elapsed:.2f}s ({tps:.1f} tokens/sec)"
            st.session_state["last_report_file"] = f"incident_report_{alert.id}.md"

    if "last_report_md" in st.session_state:
        st.success(st.session_state["last_report_meta"])
        st.markdown(st.session_state["last_report_md"])
        st.download_button(
            label="Download Incident Report (.md)",
            data=st.session_state["last_report_md"],
            file_name=st.session_state["last_report_file"],
            mime="text/markdown",
            on_click="ignore",
        )
