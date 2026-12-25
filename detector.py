import json
import os
import re
import sqlite3
import time
from collections import deque
from urllib.parse import unquote
import numpy as np
from sklearn.ensemble import IsolationForest

LOG_FILE = "logs/access.json"
DB_FILE = "soc_events.db"

SIGNATURES = [
    ("SQL Injection", "CRITICAL", "T1190", re.compile(r"('|--|\bunion\b|\bselect\b|\bor\s+1=1|sleep\(|benchmark\()", re.I)),
    ("Cross-Site Scripting (XSS)", "HIGH", "T1059.007", re.compile(r"(<script|javascript:|onerror=|onload=|alert\()", re.I)),
    ("Path Traversal / LFI", "HIGH", "T1083", re.compile(r"(\.\./|\.\.\\|/etc/passwd|\.env|wp-admin|ftp/)", re.I)),
    ("Recon / Automated Scanner", "MEDIUM", "T1595", re.compile(r"(nmap|sqlmap|nikto|ffuf|gobuster|hydra|dirb|masscan)", re.I)),
]

def init_db():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT, ip TEXT, method TEXT, uri TEXT,
            status INTEGER, ua TEXT, req_time REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT, ip TEXT, attack_type TEXT, severity TEXT,
            mitre_id TEXT, method TEXT, uri TEXT, ua TEXT,
            status INTEGER, detector TEXT, anomaly_score REAL
        )
    """)
    conn.commit()
    return conn

def train_baseline_ml():
    rng = np.random.default_rng(42)
    uri_len = rng.normal(25, 10, 300).clip(1, 80)
    status = rng.choice([200, 304, 200, 200], 300)
    specials = rng.integers(0, 4, 300)
    burst = rng.integers(1, 8, 300)
    X_normal = np.column_stack([uri_len, status, specials, burst])
    model = IsolationForest(contamination=0.02, random_state=42)
    model.fit(X_normal)
    return model

def main():
    conn = init_db()
    ml_model = train_baseline_ml()
    recent_timestamps = deque()

    print("[+] Mini-SOC Real-Time Detector + ML Engine started.")
    print(f"[+] Watching {LOG_FILE} ...")

    while not os.path.exists(LOG_FILE):
        time.sleep(0.5)

    with open(LOG_FILE, "r") as f:
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue

            try:
                log = json.loads(line.strip())
            except json.JSONDecodeError:
                continue

            now = time.time()
            recent_timestamps.append(now)
            while recent_timestamps and now - recent_timestamps[0] > 5.0:
                recent_timestamps.popleft()
            burst_rate = len(recent_timestamps)

            uri_raw = log.get("uri", "")
            uri_decoded = unquote(uri_raw)
            ua = log.get("ua", "")
            status = int(log.get("status", 200))
            method = log.get("method", "GET")
            ip = log.get("ip", "unknown")
            ts = log.get("time", "")
            req_time = float(log.get("req_time", 0.0))

            conn.execute(
                "INSERT INTO requests (time, ip, method, uri, status, ua, req_time) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ts, ip, method, uri_decoded, status, ua, req_time),
            )

            matched = False
            combined_payload = f"{uri_decoded} {ua}"
            for name, severity, mitre_id, pattern in SIGNATURES:
                if pattern.search(combined_payload):
                    conn.execute(
                        """INSERT INTO alerts (time, ip, attack_type, severity, mitre_id, method, uri, ua, status, detector, anomaly_score)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (ts, ip, name, severity, mitre_id, method, uri_decoded, ua, status, "Signature IDS", -0.5),
                    )
                    print(f"[ALERT][{severity}] {name} ({mitre_id}) | {method} {uri_decoded[:70]}")
                    matched = True
                    break

            special_chars = sum(uri_decoded.count(c) for c in ["'", '"', "<", ">", ";", "%", "=", "..", "|"])
            features = np.array([[len(uri_decoded), status, special_chars, burst_rate]])
            pred = ml_model.predict(features)[0]
            score = float(ml_model.decision_function(features)[0])

            if not matched and pred == -1 and (burst_rate >= 18 or status in (401, 403, 500) or len(uri_decoded) > 95):
                attack_label = "High-Velocity Brute-Force / Fuzzing" if burst_rate >= 18 else "ML Behavioral Anomaly"
                conn.execute(
                    """INSERT INTO alerts (time, ip, attack_type, severity, mitre_id, method, uri, ua, status, detector, anomaly_score)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ts, ip, attack_label, "HIGH", "T1110", method, uri_decoded, ua, status, "IsolationForest ML", round(score, 4)),
                )
                print(f"[ML-ALERT][HIGH] {attack_label} (burst={burst_rate}/5s, score={score:.3f}) | {uri_decoded[:60]}")

            conn.commit()

if __name__ == "__main__":
    main()
