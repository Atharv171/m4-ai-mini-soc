# M4 Apple Silicon Mini-SOC, Active SOAR & Offline AI Threat Analyst

A self-hosted, end-to-end **Security Operations Center (SOC)** and **Active SOAR** platform engineered for Apple Silicon (M4, 16 GB Unified Memory). It combines containerized target instrumentation, hybrid **Signature + Machine Learning (Isolation Forest)** intrusion detection, dynamic **Nginx WAF IP containment**, and **100% offline LLM incident triage** accelerated on the M4 Metal GPU via **Apple MLX**.

## Dashboard Preview
![SOC Dashboard](dashboard.png)
## Architecture

~~~text
[Red Team / attack_sim.py / Burp Suite]
                 |  (587.2 req/sec concurrent load)
                 v
   [Nginx WAF Gateway :8080] --> Dynamic blocklist.conf (HTTP 403 SOAR)
        |              |
        | (proxy)      | (structured JSON logs)
        v              v
[OWASP Juice Shop]  [Hybrid IDS Engine: detector.py]
 (Docker isolated)    |-- OWASP Signature Rules (MITRE ATT&CK mapped)
                      +-- Isolation Forest ML (burst & behavioral anomalies)
                                   |
                                   v
                        [SQLite WAL Event Store]
                                   |
                                   v
              [Streamlit SOC Command Center :8501]
               |-- Live Metrics & M4 Hardware Telemetry
               |-- Active SOAR (1-Click Nginx IP Block / Reset)
               +-- Local Apple MLX GPU Analyst (Qwen2.5-3B-4bit) --> .md Report
~~~

## Detection & Response Matrix

| Layer | Threats Covered | MITRE ATT&CK |
| :--- | :--- | :--- |
| **Signature IDS** | SQL Injection (`' OR 1=1--`, `UNION SELECT`) | `T1190` |
| **Signature IDS** | Cross-Site Scripting (`<script>`, `onerror=`) | `T1059.007` |
| **Signature IDS** | Path Traversal & LFI (`../`, `/etc/passwd`, `.env`) | `T1083` |
| **Signature IDS** | Automated Scanners (`nmap`, `sqlmap`, `nikto`, `hydra`) | `T1595` |
| **Isolation Forest ML** | High-Velocity Brute-Force & API Fuzzing Bursts | `T1110` |
| **Active SOAR** | Live `deny <ip>;` injection + zero-downtime `nginx -s reload` | Automated Containment |

## Verified Apple M4 (16 GB) Benchmarks

* **Concurrent Attack Stress Test:** Processed **240 multi-threaded attack requests in 0.41s (587.2 req/sec)** through Nginx + real-time Python ML detection with zero dropped alerts.
* **Local Metal GPU AI Triage:** `Qwen2.5-3B-Instruct-4bit` (~1.75 GB footprint) running 100% offline on Apple MLX with zero cloud API cost and full log privacy.

## Quick Start

~~~bash
touch nginx/blocklist.conf
docker compose up -d
uv venv --python 3.12 && source .venv/bin/activate
uv pip install -r requirements.txt
python detector.py
streamlit run dashboard.py
python attack_sim.py
~~~

## Ethical Use Notice
All offensive payloads and scans run strictly against a local, isolated `127.0.0.1` Docker environment (OWASP Juice Shop) for defensive research and educational testing.
