"""
Correlation engine: group alerts into incidents using NetworkX graphs.

Groups alerts by shared host, user, IP, and time window. Each incident
gets kill-chain timeline, ATT&CK technique tags, and a risk score.
"""
import json
import datetime
import uuid
import networkx as nx
from typing import List, Dict, Optional
from backend.mitre_attack import TECHNIQUES, KILL_CHAIN_PHASES, get_phase_order
from simulator.generator import get_host_criticality
from backend.threat_intel import is_known_malicious


def _time_close(ts1, ts2, window_seconds: int) -> bool:
    """Check if two timestamps are within the correlation window."""
    if isinstance(ts1, str):
        ts1 = datetime.datetime.fromisoformat(ts1)
    if isinstance(ts2, str):
        ts2 = datetime.datetime.fromisoformat(ts2)
    return abs((ts1 - ts2).total_seconds()) <= window_seconds


def correlate_alerts(alerts: List[Dict], time_window: int = 3600) -> List[Dict]:
    """
    Build a correlation graph and cluster alerts into incidents.

    Two alerts are correlated if they share the same user, host, or IP
    AND are within the time window.
    """
    if not alerts:
        return []

    # Build graph: each alert is a node, edges connect correlated alerts
    G = nx.Graph()
    for alert in alerts:
        G.add_node(alert["id"], data=alert)

    alert_list = list(alerts)
    for i in range(len(alert_list)):
        for j in range(i + 1, len(alert_list)):
            a1, a2 = alert_list[i], alert_list[j]
            # Check time proximity
            ts1 = a1.get("created_at", a1.get("timestamp"))
            ts2 = a2.get("created_at", a2.get("timestamp"))
            if not _time_close(ts1, ts2, time_window):
                continue
            # Check shared attributes via the event data
            e1_id = a1.get("event_id", "")
            e2_id = a2.get("event_id", "")
            shared = False
            # We'll use event metadata passed through the alert
            user1 = a1.get("_user", "")
            user2 = a2.get("_user", "")
            host1 = a1.get("_host", "")
            host2 = a2.get("_host", "")
            ip1 = a1.get("_src_ip", "")
            ip2 = a2.get("_src_ip", "")
            if user1 and user2 and user1 == user2:
                shared = True
            if host1 and host2 and host1 == host2:
                shared = True
            if ip1 and ip2 and ip1 == ip2 and ip1:
                shared = True
            if shared:
                G.add_edge(a1["id"], a2["id"])

    # Find connected components = incidents
    incidents = []
    for idx, component in enumerate(nx.connected_components(G)):
        component_alerts = [G.nodes[n]["data"] for n in component]
        incident = _build_incident(component_alerts, idx + 1)
        incidents.append(incident)

    # Sort by risk score descending
    incidents.sort(key=lambda x: x["risk_score"], reverse=True)
    return incidents


def _build_incident(alerts: List[Dict], idx: int) -> Dict:
    """Construct an incident dict from a cluster of correlated alerts."""
    # Collect metadata
    technique_ids = list(set(a.get("technique_id", "") for a in alerts if a.get("technique_id")))
    affected_hosts = list(set(a.get("_host", "") for a in alerts if a.get("_host")))
    affected_users = list(set(a.get("_user", "") for a in alerts if a.get("_user")))
    affected_ips = list(set(
        a.get("_src_ip", "") for a in alerts if a.get("_src_ip")
    ) | set(
        a.get("_dst_ip", "") for a in alerts if a.get("_dst_ip") and not a.get("_dst_ip", "").startswith("10.0")
    ))

    # Determine kill-chain stages from technique mappings
    kill_chain_stages = []
    for tid in technique_ids:
        tech = TECHNIQUES.get(tid, {})
        phase = tech.get("kill_chain_phase", "unknown")
        if phase not in kill_chain_stages:
            kill_chain_stages.append(phase)
    kill_chain_stages.sort(key=get_phase_order)

    # Determine severity
    severities = [a.get("severity", "low") for a in alerts]
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_sev = max(severities, key=lambda s: sev_order.get(s, 0))

    # Compute risk score
    risk_score, risk_breakdown = compute_risk_score(alerts, affected_hosts, kill_chain_stages, technique_ids)

    # Determine scenario (for ground-truth)
    scenarios = set(a.get("_scenario_id") for a in alerts if a.get("_scenario_id"))

    # Build title
    title = _generate_title(technique_ids, affected_users, affected_hosts, max_sev)

    # Timestamps
    timestamps = []
    for a in alerts:
        ts = a.get("created_at")
        if isinstance(ts, str):
            ts = datetime.datetime.fromisoformat(ts)
        if ts:
            timestamps.append(ts)
    earliest = min(timestamps) if timestamps else datetime.datetime.utcnow()
    latest = max(timestamps) if timestamps else datetime.datetime.utcnow()

    incident = {
        "id": f"inc-{idx:03d}",
        "title": title,
        "description": f"Correlated incident with {len(alerts)} alerts spanning {len(kill_chain_stages)} kill-chain stages",
        "severity": max_sev,
        "risk_score": risk_score,
        "risk_breakdown": json.dumps(risk_breakdown),
        "status": "open",
        "kill_chain_stages": json.dumps(kill_chain_stages),
        "technique_ids": json.dumps(technique_ids),
        "affected_hosts": json.dumps(affected_hosts),
        "affected_users": json.dumps(affected_users),
        "affected_ips": json.dumps([ip for ip in affected_ips if ip]),
        "explanation": "",
        "created_at": earliest,
        "updated_at": latest,
        "_alert_ids": [a["id"] for a in alerts],
        "_scenarios": list(scenarios),
    }
    return incident


def compute_risk_score(
    alerts: List[Dict],
    affected_hosts: List[str],
    kill_chain_stages: List[str],
    technique_ids: List[str],
) -> tuple[float, Dict]:
    """
    Compute risk score as:
    score = severity_score * 0.25 + confidence_avg * 0.20 + asset_criticality * 0.20
            + chain_depth * 0.20 + threat_intel_hit * 0.15

    Returns (score 0-100, breakdown dict).
    """
    # Severity score (max severity)
    sev_scores = {"critical": 100, "high": 75, "medium": 50, "low": 25}
    severities = [a.get("severity", "low") for a in alerts]
    severity_score = max(sev_scores.get(s, 25) for s in severities)

    # Confidence average
    confidences = [a.get("confidence", 0.5) for a in alerts]
    confidence_avg = (sum(confidences) / len(confidences)) * 100 if confidences else 50

    # Asset criticality (max among affected hosts)
    crits = [get_host_criticality(h) for h in affected_hosts]
    asset_criticality = (max(crits) / 10.0) * 100 if crits else 30

    # Kill-chain depth (more stages = higher risk)
    chain_depth = min(100, (len(kill_chain_stages) / len(KILL_CHAIN_PHASES)) * 100)

    # Threat intel hits
    threat_intel_hits = 0
    for a in alerts:
        for ip_field in ["_src_ip", "_dst_ip"]:
            ip = a.get(ip_field, "")
            if ip and is_known_malicious(ip):
                threat_intel_hits += 1
    ti_score = min(100, threat_intel_hits * 25)

    # Weighted score
    score = (
        severity_score * 0.25 +
        confidence_avg * 0.20 +
        asset_criticality * 0.20 +
        chain_depth * 0.20 +
        ti_score * 0.15
    )
    score = round(min(100, max(0, score)), 1)

    breakdown = {
        "severity": {"value": severity_score, "weight": 0.25, "detail": f"Max severity: {max(severities, key=lambda s: sev_scores.get(s, 0))}"},
        "confidence": {"value": round(confidence_avg, 1), "weight": 0.20, "detail": f"Avg detection confidence: {confidence_avg:.0f}%"},
        "asset_criticality": {"value": round(asset_criticality, 1), "weight": 0.20, "detail": f"Highest asset criticality: {max(crits) if crits else 'N/A'}/10"},
        "chain_depth": {"value": round(chain_depth, 1), "weight": 0.20, "detail": f"{len(kill_chain_stages)} kill-chain stages"},
        "threat_intel": {"value": ti_score, "weight": 0.15, "detail": f"{threat_intel_hits} threat-intel IOC matches"},
    }

    return score, breakdown


def _generate_title(technique_ids: List[str], users: List[str], hosts: List[str], severity: str) -> str:
    """Generate a human-readable incident title."""
    # Check for specific attack patterns
    tids = set(technique_ids)
    if "T1566" in tids or "T1566.001" in tids:
        if "T1048" in tids or "T1041" in tids:
            return f"Phishing to Data Exfiltration Chain — {', '.join(users[:2])}"
        return f"Phishing Attack Targeting {', '.join(users[:2])}"
    if "T1110" in tids or "T1110.001" in tids:
        return f"Brute Force / Account Takeover — {', '.join(users[:2])}"
    if "T1486" in tids:
        return f"Ransomware Activity on {', '.join(hosts[:2])}"
    if "T1021" in tids or "T1570" in tids:
        return f"Lateral Movement Detected — {', '.join(hosts[:3])}"
    if "T1003" in tids:
        return f"Credential Dumping on {', '.join(hosts[:2])}"
    if severity == "critical":
        return f"Critical Security Incident — {', '.join(hosts[:2])}"
    return f"Security Incident — {', '.join(users[:2] or hosts[:2])}"


def build_attack_graph(incident: Dict, alerts: List[Dict], events: List[Dict]) -> Dict:
    """
    Build a graph representation for Cytoscape.js visualization.

    Nodes: hosts, users, IPs
    Edges: events connecting them, colored by kill-chain stage
    """
    nodes = []
    edges = []
    seen_nodes = set()

    # Phase color mapping
    phase_colors = {
        "delivery": "#f59e0b",
        "exploitation": "#ef4444",
        "installation": "#8b5cf6",
        "command-and-control": "#6366f1",
        "lateral-movement": "#ec4899",
        "reconnaissance": "#06b6d4",
        "actions-on-objectives": "#dc2626",
        "exfiltration": "#b91c1c",
    }

    for alert in alerts:
        event = None
        for e in events:
            if e["id"] == alert.get("event_id"):
                event = e
                break
        if not event:
            continue

        tech = TECHNIQUES.get(alert.get("technique_id", ""), {})
        phase = tech.get("kill_chain_phase", "unknown")
        color = phase_colors.get(phase, "#6b7280")

        # Add host node
        host = event.get("host", "")
        if host and host not in seen_nodes:
            seen_nodes.add(host)
            nodes.append({
                "data": {
                    "id": host, "label": host, "type": "host",
                    "criticality": get_host_criticality(host),
                }
            })

        # Add user node
        user = event.get("user", "")
        if user and user not in seen_nodes:
            seen_nodes.add(user)
            nodes.append({
                "data": {"id": user, "label": user, "type": "user"}
            })

        # Add external IP nodes
        for ip_field in ["src_ip", "dst_ip"]:
            ip = event.get(ip_field, "")
            if ip and not ip.startswith("10.0") and ip not in seen_nodes:
                seen_nodes.add(ip)
                malicious = is_known_malicious(ip)
                nodes.append({
                    "data": {
                        "id": ip, "label": ip, "type": "ip",
                        "malicious": malicious,
                    }
                })

        # Add edges
        src = event.get("src_ip", "")
        dst_ip = event.get("dst_ip", "")
        if user and host:
            edges.append({
                "data": {
                    "id": f"e-{alert['id']}-uh",
                    "source": user, "target": host,
                    "label": alert.get("technique_name", ""),
                    "event_id": event["id"],
                    "phase": phase, "color": color,
                    "technique_id": alert.get("technique_id", ""),
                }
            })
        if host and dst_ip and not dst_ip.startswith("10.0") and dst_ip in seen_nodes:
            edges.append({
                "data": {
                    "id": f"e-{alert['id']}-hd",
                    "source": host, "target": dst_ip,
                    "label": alert.get("technique_name", ""),
                    "event_id": event["id"],
                    "phase": phase, "color": color,
                    "technique_id": alert.get("technique_id", ""),
                }
            })
        if src and not src.startswith("10.0") and src in seen_nodes and host:
            edges.append({
                "data": {
                    "id": f"e-{alert['id']}-sh",
                    "source": src, "target": host,
                    "label": alert.get("technique_name", ""),
                    "event_id": event["id"],
                    "phase": phase, "color": color,
                    "technique_id": alert.get("technique_id", ""),
                }
            })

    return {"nodes": nodes, "edges": edges}
