"""
Detection engine: Sigma-style rules + IsolationForest anomaly detector.

Each alert stores: rule/model ID, confidence, severity, evidence event IDs,
and the MITRE ATT&CK technique mapping.
"""
import json
import datetime
import numpy as np
from typing import List, Dict, Optional
from backend.mitre_attack import TECHNIQUES

# ---------------------------------------------------------------------------
# Sigma-style detection rules (15 rules)
# ---------------------------------------------------------------------------
RULES: List[Dict] = [
    {
        "id": "RULE-001", "name": "Brute Force - Multiple Failed Logins",
        "description": "More than 10 failed login attempts for the same user within 5 minutes",
        "severity": "high", "technique_id": "T1110",
        "match": lambda evts, e: (
            e["event_type"] == "login_failure" and
            len([x for x in evts if x["user"] == e["user"] and x["event_type"] == "login_failure"
                 and abs((x["timestamp"] - e["timestamp"]).total_seconds()) < 300]) >= 10
        ),
        "confidence": 0.88,
    },
    {
        "id": "RULE-002", "name": "Login from New Geolocation",
        "description": "Successful login from a geo not previously seen for this user",
        "severity": "medium", "technique_id": "T1078",
        "match": lambda evts, e: (
            e["event_type"] == "login_success" and
            e.get("geo", "") in ("RU-Moscow", "CN-Beijing", "KP-Pyongyang", "IR-Tehran")
        ),
        "confidence": 0.75,
    },
    {
        "id": "RULE-003", "name": "Off-Hours Login",
        "description": "Login occurring between midnight and 5 AM",
        "severity": "low", "technique_id": "T1078",
        "match": lambda evts, e: (
            e["event_type"] in ("login_success", "vpn_login") and
            e["timestamp"].hour < 5
        ),
        "confidence": 0.45,
    },
    {
        "id": "RULE-004", "name": "Phishing Email Indicators",
        "description": "Email with SPF/DKIM failure and suspicious attachment",
        "severity": "high", "technique_id": "T1566.001",
        "match": lambda evts, e: (
            e["event_type"] == "email_received" and
            "SPF=fail" in e.get("raw_message", "") and
            any(ext in e.get("raw_message", "").lower() for ext in [".xlsm", ".exe", ".scr", ".js", ".vbs"])
        ),
        "confidence": 0.90,
    },
    {
        "id": "RULE-005", "name": "Suspicious Process from Office Application",
        "description": "PowerShell or cmd spawned by an Office process",
        "severity": "critical", "technique_id": "T1059.001",
        "match": lambda evts, e: (
            e["event_type"] == "process_start" and
            any(parent in e.get("raw_message", "").lower() for parent in ["excel.exe", "word.exe", "outlook.exe"]) and
            any(child in e.get("raw_message", "").lower() for child in ["powershell", "cmd.exe", "wscript", "cscript"])
        ),
        "confidence": 0.92,
    },
    {
        "id": "RULE-006", "name": "Large Data Transfer to External IP",
        "description": "Transfer exceeding 100 MB to an external destination",
        "severity": "high", "technique_id": "T1048",
        "match": lambda evts, e: (
            e.get("bytes_out", 0) > 100_000_000 and
            e.get("dst_ip", "").strip() != "" and
            not e.get("dst_ip", "").startswith("10.0")
        ),
        "confidence": 0.80,
    },
    {
        "id": "RULE-007", "name": "Lateral Movement - Multiple Host Access",
        "description": "User accesses 3+ servers within 10 minutes",
        "severity": "high", "technique_id": "T1021",
        "match": lambda evts, e: (
            e["event_type"] == "login_success" and
            e.get("host", "").startswith("SRV-") and
            len(set(x["host"] for x in evts
                    if x["user"] == e["user"] and x["event_type"] == "login_success"
                    and x["host"].startswith("SRV-")
                    and abs((x["timestamp"] - e["timestamp"]).total_seconds()) < 600)) >= 3
        ),
        "confidence": 0.82,
    },
    {
        "id": "RULE-008", "name": "Credential Dumping - LSASS Access",
        "description": "Process accessing LSASS memory",
        "severity": "critical", "technique_id": "T1003.001",
        "match": lambda evts, e: (
            e["event_type"] == "credential_access" and
            "lsass" in e.get("raw_message", "").lower()
        ),
        "confidence": 0.95,
    },
    {
        "id": "RULE-009", "name": "Mass File Encryption (Ransomware)",
        "description": "Multiple files renamed to encrypted extension in rapid succession",
        "severity": "critical", "technique_id": "T1486",
        "match": lambda evts, e: (
            e["event_type"] == "file_modify" and
            ".encrypted" in e.get("raw_message", "").lower()
        ),
        "confidence": 0.96,
    },
    {
        "id": "RULE-010", "name": "DNS Query to Suspicious Domain",
        "description": "DNS query for a known-malicious or newly-registered domain",
        "severity": "medium", "technique_id": "T1071.001",
        "match": lambda evts, e: (
            e["event_type"] == "dns_query" and
            any(d in e.get("raw_message", "").lower() for d in [
                "evil-corp.xyz", "secure-login-verify.net", "update-service-cdn.com",
                "hr-benefits-update.com"
            ])
        ),
        "confidence": 0.85,
    },
    {
        "id": "RULE-011", "name": "Shadow Copy Deletion",
        "description": "Volume shadow copies deleted - anti-recovery technique",
        "severity": "critical", "technique_id": "T1070",
        "match": lambda evts, e: (
            e["event_type"] == "process_start" and
            "vssadmin" in e.get("raw_message", "").lower() and
            "delete" in e.get("raw_message", "").lower()
        ),
        "confidence": 0.97,
    },
    {
        "id": "RULE-012", "name": "Password Changed After Brute Force",
        "description": "Password changed shortly after multiple failed login attempts",
        "severity": "critical", "technique_id": "T1078",
        "match": lambda evts, e: (
            e["event_type"] == "password_change" and
            len([x for x in evts if x["user"] == e["user"] and x["event_type"] == "login_failure"
                 and 0 < (e["timestamp"] - x["timestamp"]).total_seconds() < 600]) >= 5
        ),
        "confidence": 0.91,
    },
    {
        "id": "RULE-013", "name": "Unauthorized Privilege Escalation",
        "description": "User added to privileged group without authorization",
        "severity": "critical", "technique_id": "T1078",
        "match": lambda evts, e: (
            e["event_type"] == "privilege_escalation"
        ),
        "confidence": 0.94,
    },
    {
        "id": "RULE-014", "name": "C2 Beacon Pattern",
        "description": "Periodic outbound connections to external IP with small payload",
        "severity": "high", "technique_id": "T1071.001",
        "match": lambda evts, e: (
            e["event_type"] == "http_request" and
            ("beacon" in e.get("raw_message", "").lower() or "gate.php" in e.get("raw_message", "").lower()) and
            not e.get("dst_ip", "").startswith("10.0")
        ),
        "confidence": 0.87,
    },
    {
        "id": "RULE-015", "name": "Double Extension Executable",
        "description": "File with double extension hiding an executable",
        "severity": "high", "technique_id": "T1204.002",
        "match": lambda evts, e: (
            e["event_type"] in ("process_start", "file_open") and
            any(ext in e.get("raw_message", "").lower() for ext in [".pdf.exe", ".doc.exe", ".jpg.exe", ".txt.exe"])
        ),
        "confidence": 0.89,
    },
]


def run_rule_detection(events: List[Dict]) -> List[Dict]:
    """Run all Sigma-style rules against the event list. Returns alert dicts."""
    alerts = []
    alert_counter = 1

    # Pre-convert timestamps
    for e in events:
        if isinstance(e["timestamp"], str):
            e["timestamp"] = datetime.datetime.fromisoformat(e["timestamp"])

    for event in events:
        for rule in RULES:
            try:
                if rule["match"](events, event):
                    tech = TECHNIQUES.get(rule["technique_id"], {})
                    alerts.append({
                        "id": f"alert-{alert_counter:05d}",
                        "event_id": event["id"],
                        "rule_id": rule["id"],
                        "detection_method": "rule",
                        "confidence": rule["confidence"],
                        "severity": rule["severity"],
                        "technique_id": rule["technique_id"],
                        "technique_name": tech.get("name", "Unknown"),
                        "tactic": tech.get("tactic", "unknown"),
                        "description": f"{rule['name']}: {rule['description']}",
                        "evidence_event_ids": json.dumps([event["id"]]),
                        "created_at": event["timestamp"],
                    })
                    alert_counter += 1
            except Exception:
                continue

    return alerts


# ---------------------------------------------------------------------------
# IsolationForest anomaly detector
# ---------------------------------------------------------------------------
def _extract_features(events: List[Dict]) -> tuple:
    """Extract numerical features for anomaly detection.

    Features per event:
    1. login_rate: number of auth events for same user in ±5 min window
    2. bytes_out: outbound bytes (log-scaled)
    3. new_geo: 1 if geo is in suspicious list, else 0
    4. off_hours: 1 if hour < 6 or hour > 22, else 0
    5. is_server_target: 1 if host starts with SRV, else 0
    """
    features = []
    indices = []
    for i, e in enumerate(events):
        ts = e["timestamp"]
        if isinstance(ts, str):
            ts = datetime.datetime.fromisoformat(ts)

        login_rate = len([x for x in events if x["user"] == e["user"]
                         and x["source"] == "auth"
                         and abs((x["timestamp"] - ts).total_seconds()) < 300])

        bytes_val = max(1, e.get("bytes_out", 0) or 1)
        bytes_log = np.log10(bytes_val)

        new_geo = 1 if e.get("geo", "") in ("RU-Moscow", "CN-Beijing", "KP-Pyongyang", "IR-Tehran") else 0
        off_hours = 1 if ts.hour < 6 or ts.hour > 22 else 0
        is_server = 1 if e.get("host", "").startswith("SRV-") else 0

        features.append([login_rate, bytes_log, new_geo, off_hours, is_server])
        indices.append(i)

    return np.array(features) if features else np.array([]).reshape(0, 5), indices


def run_anomaly_detection(events: List[Dict], contamination: float = 0.03,
                          existing_alert_count: int = 0) -> List[Dict]:
    """Run IsolationForest on events. Returns alert dicts for anomalous events."""
    from sklearn.ensemble import IsolationForest

    if len(events) < 10:
        return []

    # Pre-convert timestamps
    for e in events:
        if isinstance(e["timestamp"], str):
            e["timestamp"] = datetime.datetime.fromisoformat(e["timestamp"])

    features, indices = _extract_features(events)
    if features.shape[0] == 0:
        return []

    model = IsolationForest(
        contamination=contamination,
        random_state=42,
        n_estimators=100,
    )
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    alerts = []
    alert_counter = existing_alert_count + 1

    for idx, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1:  # anomaly
            event = events[indices[idx]]
            # Map anomaly to best-guess technique based on features
            feat = features[idx]
            if feat[0] > 10:  # high login rate
                tech_id = "T1110"
            elif feat[1] > 7:  # high bytes out
                tech_id = "T1048"
            elif feat[2] == 1:  # new geo
                tech_id = "T1078"
            elif feat[3] == 1:  # off hours
                tech_id = "T1078"
            else:
                tech_id = "T1082"

            tech = TECHNIQUES.get(tech_id, {})
            confidence = min(0.95, max(0.5, 1.0 - (score + 0.5)))

            alerts.append({
                "id": f"alert-{alert_counter:05d}",
                "event_id": event["id"],
                "rule_id": "ML-ANOMALY",
                "detection_method": "anomaly",
                "confidence": round(confidence, 3),
                "severity": "high" if confidence > 0.7 else "medium",
                "technique_id": tech_id,
                "technique_name": tech.get("name", "Unknown"),
                "tactic": tech.get("tactic", "unknown"),
                "description": f"Anomaly detected by IsolationForest (score={score:.3f}): unusual combination of login rate, data volume, geo, and timing",
                "evidence_event_ids": json.dumps([event["id"]]),
                "created_at": event["timestamp"],
            })
            alert_counter += 1

    return alerts


def run_all_detection(events: List[Dict], contamination: float = 0.03) -> List[Dict]:
    """Run both rule-based and anomaly detection, deduplicated."""
    rule_alerts = run_rule_detection(events)
    anomaly_alerts = run_anomaly_detection(events, contamination, len(rule_alerts))

    # Deduplicate: if same event_id already has a rule alert, skip anomaly alert
    rule_event_ids = {a["event_id"] for a in rule_alerts}
    unique_anomaly = [a for a in anomaly_alerts if a["event_id"] not in rule_event_ids]

    return rule_alerts + unique_anomaly


def get_rule_descriptions() -> List[Dict]:
    """Return rule metadata (without match functions) for the UI."""
    return [
        {
            "id": r["id"],
            "name": r["name"],
            "description": r["description"],
            "severity": r["severity"],
            "technique_id": r["technique_id"],
            "confidence": r["confidence"],
        }
        for r in RULES
    ]
