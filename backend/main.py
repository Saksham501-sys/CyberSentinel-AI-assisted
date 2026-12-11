"""
CyberSentinel — FastAPI application.

All REST and WebSocket endpoints for the SOC dashboard.
"""
import json
import csv
import io
import datetime
import asyncio
import uuid
from typing import List, Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, text

from backend.config import settings
from backend.database import get_db, init_db, SessionLocal, engine
from backend.models import (
    Event, Alert, Incident, Asset, ResponseAction, AuditLog,
    AppSettings, incident_alerts, Base,
)
from backend.detection import run_all_detection, get_rule_descriptions
from backend.correlation import correlate_alerts, build_attack_graph, compute_risk_score
from backend.explainer import (
    generate_explanation, analyze_phishing_email, sanitize_log_content,
)
from backend.threat_intel import enrich_ip, enrich_domain, get_all_iocs, is_known_malicious
from backend.mitre_attack import get_all_techniques, TECHNIQUES

# ---------------------------------------------------------------------------
# WebSocket connection manager
# ---------------------------------------------------------------------------
class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

ws_manager = ConnectionManager()

# Replay state
replay_state = {"running": False, "speed": 1.0, "task": None, "scenario": "all"}

# Triage feedback weights (simple in-memory)
triage_feedback = {"weight_adjustment": 0.0}

# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        if db.query(func.count(Event.id)).scalar() == 0:
            seed_data(db)
    finally:
        db.close()
    yield

app = FastAPI(
    title="CyberSentinel API",
    description="AI-assisted Security Operations Center",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "ok", "version": "1.0.0"}

# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
@app.get("/api/events")
def list_events(
    source: Optional[str] = None,
    host: Optional[str] = None,
    user: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    is_malicious: Optional[bool] = None,
    scenario_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(100, le=5000),
    offset: int = 0,
    db: Session = Depends(get_db),
):
    q = db.query(Event).order_by(Event.timestamp.desc())
    if source:
        q = q.filter(Event.source == source)
    if host:
        q = q.filter(Event.host == host)
    if user:
        q = q.filter(Event.user == user)
    if event_type:
        q = q.filter(Event.event_type == event_type)
    if severity:
        q = q.filter(Event.severity_raw == severity)
    if is_malicious is not None:
        q = q.filter(Event.is_malicious == is_malicious)
    if scenario_id:
        q = q.filter(Event.scenario_id == scenario_id)
    if search:
        q = q.filter(Event.raw_message.ilike(f"%{search}%"))
    total = q.count()
    events = q.offset(offset).limit(limit).all()
    return {"total": total, "events": [e.to_dict() for e in events]}


@app.get("/api/events/{event_id}")
def get_event(event_id: str, db: Session = Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(404, "Event not found")
    return event.to_dict()


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
@app.get("/api/alerts")
def list_alerts(
    severity: Optional[str] = None,
    detection_method: Optional[str] = None,
    technique_id: Optional[str] = None,
    limit: int = Query(100, le=5000),
    offset: int = 0,
    db: Session = Depends(get_db),
):
    q = db.query(Alert).order_by(Alert.created_at.desc())
    if severity:
        q = q.filter(Alert.severity == severity)
    if detection_method:
        q = q.filter(Alert.detection_method == detection_method)
    if technique_id:
        q = q.filter(Alert.technique_id == technique_id)
    total = q.count()
    alerts = q.offset(offset).limit(limit).all()
    return {"total": total, "alerts": [a.to_dict() for a in alerts]}


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------
@app.get("/api/incidents")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, le=200),
    offset: int = 0,
    db: Session = Depends(get_db),
):
    q = db.query(Incident).order_by(Incident.risk_score.desc())
    if status:
        q = q.filter(Incident.status == status)
    if severity:
        q = q.filter(Incident.severity == severity)
    total = q.count()
    incidents = q.offset(offset).limit(limit).all()
    return {"total": total, "incidents": [i.to_dict() for i in incidents]}


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")
    return incident.to_dict()


@app.get("/api/incidents/{incident_id}/graph")
def get_incident_graph(incident_id: str, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")
    alerts_data = [a.to_dict() for a in incident.alerts]
    event_ids = [a.event_id for a in incident.alerts]
    events = db.query(Event).filter(Event.id.in_(event_ids)).all()
    events_data = [e.to_dict() for e in events]
    graph = build_attack_graph(incident.to_dict(), alerts_data, events_data)
    return graph


@app.put("/api/incidents/{incident_id}/status")
def update_incident_status(incident_id: str, body: dict, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")
    new_status = body.get("status", "")
    if new_status not in ("open", "investigating", "resolved", "false_positive"):
        raise HTTPException(400, "Invalid status")
    incident.status = new_status
    incident.updated_at = datetime.datetime.utcnow()
    # Log
    audit = AuditLog(
        id=str(uuid.uuid4()),
        action="status_change",
        incident_id=incident_id,
        analyst=body.get("analyst", "analyst"),
        details=f"Status changed to {new_status}",
        timestamp=datetime.datetime.utcnow(),
    )
    db.add(audit)

    # If marked false_positive, adjust triage weight
    if new_status == "false_positive":
        triage_feedback["weight_adjustment"] -= settings.TRIAGE_FEEDBACK_WEIGHT
        audit2 = AuditLog(
            id=str(uuid.uuid4()),
            action="triage_feedback",
            incident_id=incident_id,
            analyst=body.get("analyst", "analyst"),
            details=f"False positive feedback: triage weight adjusted by -{settings.TRIAGE_FEEDBACK_WEIGHT:.2f}",
            timestamp=datetime.datetime.utcnow(),
        )
        db.add(audit2)

    db.commit()
    return incident.to_dict()


@app.get("/api/incidents/{incident_id}/explanation")
def get_incident_explanation(incident_id: str, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")
    if incident.explanation:
        return {"explanation": incident.explanation, "cached": True}
    # Generate
    alerts_list = [a.to_dict() for a in incident.alerts]
    event_ids = [a.event_id for a in incident.alerts]
    events = db.query(Event).filter(Event.id.in_(event_ids)).all()
    events_data = [e.to_dict() for e in events]
    explanation = generate_explanation(incident.to_dict(), alerts_list, events_data)
    incident.explanation = explanation
    incident.updated_at = datetime.datetime.utcnow()
    db.commit()
    return {"explanation": explanation, "cached": False}


# ---------------------------------------------------------------------------
# Response Actions
# ---------------------------------------------------------------------------
@app.get("/api/incidents/{incident_id}/actions")
def list_actions(incident_id: str, db: Session = Depends(get_db)):
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == incident_id).all()
    return [a.to_dict() for a in actions]


@app.post("/api/incidents/{incident_id}/actions")
def create_action(incident_id: str, body: dict, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")
    action = ResponseAction(
        id=f"action-{uuid.uuid4().hex[:8]}",
        incident_id=incident_id,
        action_type=body.get("action_type", ""),
        target=body.get("target", ""),
        description=body.get("description", ""),
        status="pending",
        created_at=datetime.datetime.utcnow(),
    )
    db.add(action)
    audit = AuditLog(
        id=str(uuid.uuid4()),
        action="action_created",
        incident_id=incident_id,
        action_id=action.id,
        analyst=body.get("analyst", "system"),
        details=f"Response action created: {action.action_type} targeting {action.target}",
        timestamp=datetime.datetime.utcnow(),
    )
    db.add(audit)
    db.commit()
    return action.to_dict()


@app.put("/api/actions/{action_id}/approve")
def approve_action(action_id: str, body: dict, db: Session = Depends(get_db)):
    action = db.query(ResponseAction).filter(ResponseAction.id == action_id).first()
    if not action:
        raise HTTPException(404, "Action not found")
    if action.status != "pending":
        raise HTTPException(400, "Action already decided")
    action.status = "approved"
    action.analyst = body.get("analyst", "analyst")
    action.decided_at = datetime.datetime.utcnow()
    audit = AuditLog(
        id=str(uuid.uuid4()),
        action="action_approved",
        incident_id=action.incident_id,
        action_id=action_id,
        analyst=action.analyst,
        details=f"APPROVED: {action.action_type} on {action.target} [SIMULATED — no real action taken]",
        timestamp=datetime.datetime.utcnow(),
    )
    db.add(audit)
    # Positive feedback adjusts triage
    triage_feedback["weight_adjustment"] += settings.TRIAGE_FEEDBACK_WEIGHT
    db.commit()
    return action.to_dict()


@app.put("/api/actions/{action_id}/reject")
def reject_action(action_id: str, body: dict, db: Session = Depends(get_db)):
    action = db.query(ResponseAction).filter(ResponseAction.id == action_id).first()
    if not action:
        raise HTTPException(404, "Action not found")
    if action.status != "pending":
        raise HTTPException(400, "Action already decided")
    action.status = "rejected"
    action.analyst = body.get("analyst", "analyst")
    action.decided_at = datetime.datetime.utcnow()
    audit = AuditLog(
        id=str(uuid.uuid4()),
        action="action_rejected",
        incident_id=action.incident_id,
        action_id=action_id,
        analyst=action.analyst,
        details=f"REJECTED: {action.action_type} on {action.target}",
        timestamp=datetime.datetime.utcnow(),
    )
    db.add(audit)
    db.commit()
    return action.to_dict()


# ---------------------------------------------------------------------------
# Audit Log
# ---------------------------------------------------------------------------
@app.get("/api/audit")
def list_audit(
    incident_id: Optional[str] = None,
    limit: int = Query(50, le=500),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog).order_by(AuditLog.timestamp.desc())
    if incident_id:
        q = q.filter(AuditLog.incident_id == incident_id)
    logs = q.limit(limit).all()
    return [a.to_dict() for a in logs]


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------
@app.get("/api/assets")
def list_assets(db: Session = Depends(get_db)):
    assets = db.query(Asset).order_by(Asset.criticality.desc()).all()
    # Enrich with open incident counts
    result = []
    for a in assets:
        d = a.to_dict()
        # Count incidents involving this host
        incident_count = db.query(Incident).filter(
            Incident.status.in_(["open", "investigating"]),
            Incident.affected_hosts.ilike(f"%{a.hostname}%"),
        ).count()
        d["open_incidents"] = incident_count
        result.append(d)
    return result


# ---------------------------------------------------------------------------
# Dashboard Stats
# ---------------------------------------------------------------------------
@app.get("/api/stats")
def dashboard_stats(db: Session = Depends(get_db)):
    total_events = db.query(func.count(Event.id)).scalar() or 0
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    total_incidents = db.query(func.count(Incident.id)).scalar() or 0
    open_incidents = db.query(func.count(Incident.id)).filter(
        Incident.status.in_(["open", "investigating"])
    ).scalar() or 0
    high_sev_open = db.query(func.count(Incident.id)).filter(
        Incident.status.in_(["open", "investigating"]),
        Incident.severity.in_(["critical", "high"]),
    ).scalar() or 0

    # Alert reduction %
    reduction = 0
    if total_alerts > 0:
        reduction = round((1 - total_incidents / total_alerts) * 100, 1)

    # Mean time to detect (avg time from first event to incident creation)
    mttd = None
    incidents = db.query(Incident).limit(50).all()
    times = []
    for inc in incidents:
        if inc.alerts:
            event_times = []
            for a in inc.alerts:
                if a.event and a.event.timestamp:
                    event_times.append(a.event.timestamp)
            if event_times and inc.created_at:
                earliest = min(event_times)
                delta = (inc.created_at - earliest).total_seconds()
                if delta >= 0:
                    times.append(delta)
    if times:
        mttd = round(sum(times) / len(times), 1)

    # Severity distribution
    sev_dist = {}
    for sev in ["critical", "high", "medium", "low"]:
        sev_dist[sev] = db.query(func.count(Alert.id)).filter(Alert.severity == sev).scalar() or 0

    # Top affected assets
    top_assets = []
    assets = db.query(Asset).order_by(Asset.criticality.desc()).limit(10).all()
    for a in assets:
        count = db.query(Incident).filter(
            Incident.affected_hosts.ilike(f"%{a.hostname}%"),
        ).count()
        if count > 0:
            top_assets.append({"hostname": a.hostname, "criticality": a.criticality, "incidents": count})

    # Triage feedback
    feedback_weight = triage_feedback["weight_adjustment"]

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "open_incidents": open_incidents,
        "high_severity_open": high_sev_open,
        "alert_reduction_pct": reduction,
        "mean_time_to_detect_seconds": mttd,
        "severity_distribution": sev_dist,
        "top_affected_assets": top_assets,
        "triage_feedback_weight": round(feedback_weight, 3),
    }


# ---------------------------------------------------------------------------
# Threat Intel
# ---------------------------------------------------------------------------
@app.get("/api/threat-intel/iocs")
def list_iocs():
    return get_all_iocs()


@app.get("/api/threat-intel/enrich/{indicator}")
def enrich_indicator(indicator: str):
    result = enrich_ip(indicator)
    if result.get("source") == "not-found":
        result = enrich_domain(indicator)
    return result


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------
@app.get("/api/mitre/techniques")
def list_techniques():
    return get_all_techniques()


# ---------------------------------------------------------------------------
# Threat Hunt (Natural Language)
# ---------------------------------------------------------------------------
HUNT_PATTERNS = {
    "logins from new countries": {
        "description": "Find logins from unusual geographies",
        "query": {"source": "auth", "event_type": "login_success", "geo_suspicious": True},
    },
    "failed logins": {
        "description": "Find failed login attempts",
        "query": {"source": "auth", "event_type": "login_failure"},
    },
    "large downloads": {
        "description": "Find events with large outbound data transfers (>10 MB)",
        "query": {"min_bytes_out": 10_000_000},
    },
    "lateral movement": {
        "description": "Find logins to servers from workstations",
        "query": {"source": "auth", "event_type": "login_success", "host_prefix": "SRV-"},
    },
    "phishing emails": {
        "description": "Find emails with SPF/DKIM failures",
        "query": {"source": "email", "message_contains": "SPF=fail"},
    },
    "ransomware": {
        "description": "Find mass file encryption or shadow copy deletion",
        "query": {"message_contains": ".encrypted"},
    },
    "credential dumping": {
        "description": "Find LSASS access or credential harvesting",
        "query": {"event_type": "credential_access"},
    },
    "c2 communication": {
        "description": "Find command-and-control beacon patterns",
        "query": {"message_contains": "beacon"},
    },
}


@app.post("/api/hunt")
def threat_hunt(body: dict, db: Session = Depends(get_db)):
    query_text = body.get("query", "").lower().strip()
    if not query_text:
        raise HTTPException(400, "Query required")

    # Match to known patterns
    matched_pattern = None
    for pattern_key, pattern_data in HUNT_PATTERNS.items():
        if any(word in query_text for word in pattern_key.split()):
            matched_pattern = (pattern_key, pattern_data)
            break

    if not matched_pattern:
        return {
            "parsed_query": "Could not parse query. Try: 'failed logins', 'large downloads', 'phishing emails', 'lateral movement', 'ransomware', 'credential dumping', 'c2 communication'",
            "results": [],
            "total": 0,
        }

    pattern_name, pattern = matched_pattern
    q_params = pattern["query"]
    q = db.query(Event).order_by(Event.timestamp.desc())

    if "source" in q_params:
        q = q.filter(Event.source == q_params["source"])
    if "event_type" in q_params:
        q = q.filter(Event.event_type == q_params["event_type"])
    if "host_prefix" in q_params:
        q = q.filter(Event.host.like(f"{q_params['host_prefix']}%"))
    if "message_contains" in q_params:
        q = q.filter(Event.raw_message.ilike(f"%{q_params['message_contains']}%"))
    if "min_bytes_out" in q_params:
        q = q.filter(Event.bytes_out >= q_params["min_bytes_out"])
    if q_params.get("geo_suspicious"):
        q = q.filter(Event.geo.in_(["RU-Moscow", "CN-Beijing", "KP-Pyongyang", "IR-Tehran"]))

    total = q.count()
    events = q.limit(200).all()

    return {
        "parsed_query": f"Structured query for '{pattern_name}': {pattern['description']}",
        "structured_query": q_params,
        "results": [e.to_dict() for e in events],
        "total": total,
    }


# ---------------------------------------------------------------------------
# Phishing Analyzer
# ---------------------------------------------------------------------------
@app.post("/api/phishing/analyze")
def analyze_phishing(body: dict):
    headers = body.get("headers", "")
    email_body = body.get("body", "")
    if not headers and not email_body:
        raise HTTPException(400, "Email headers or body required")
    result = analyze_phishing_email(headers, email_body)
    return result


# ---------------------------------------------------------------------------
# "Why not flagged?" — Low-scored events
# ---------------------------------------------------------------------------
@app.get("/api/why-not-flagged")
def why_not_flagged(limit: int = Query(50, le=200), db: Session = Depends(get_db)):
    """Show benign-looking events and why they scored low."""
    # Get events that are from FP scenarios but NOT malicious
    fp_events = db.query(Event).filter(
        Event.scenario_id.ilike("fp-%"),
    ).order_by(Event.timestamp.desc()).limit(limit).all()

    results = []
    for e in fp_events:
        reasons = []
        scenario = e.scenario_id or ""
        if "admin-night" in scenario:
            reasons.append("Off-hours login by known admin during scheduled maintenance window")
            reasons.append("User 'ljohnson' is in IT department with admin privileges")
        elif "vuln-scanner" in scenario:
            reasons.append("Source is known vulnerability scanner appliance (SCAN-01)")
            reasons.append("Scanning activity matches authorized Nessus schedule")
        elif "backup" in scenario:
            reasons.append("Large transfer originates from backup server (SRV-BACKUP-01)")
            reasons.append("Transfer time matches scheduled backup window (1 AM)")
        elif "travel-vpn" in scenario:
            reasons.append("VPN login from known travel destination")
            reasons.append("User 'mchen' has pre-approved travel to APAC region")
        elif "prompt-injection" in scenario:
            reasons.append("Log content contains prompt-injection attempt — sanitized before analysis")
            reasons.append("Test event from low-criticality test workstation")
        else:
            reasons.append("Event falls within normal baseline behavior")

        results.append({
            "event": e.to_dict(),
            "reasons": reasons,
            "is_false_positive_trap": True,
        })

    return results


# ---------------------------------------------------------------------------
# Model Transparency
# ---------------------------------------------------------------------------
@app.get("/api/transparency")
def model_transparency(db: Session = Depends(get_db)):
    """Compute precision, recall, F1, FPR from ground-truth labels."""
    all_events = db.query(Event).all()
    all_alerts = db.query(Alert).all()

    if not all_events:
        return {"error": "No data available. Run the seed script first."}

    # Build sets
    malicious_event_ids = {e.id for e in all_events if e.is_malicious}
    benign_event_ids = {e.id for e in all_events if not e.is_malicious}
    alerted_event_ids = {a.event_id for a in all_alerts}

    # True positives: malicious events that were alerted
    tp = len(malicious_event_ids & alerted_event_ids)
    # False positives: benign events that were alerted
    fp = len(benign_event_ids & alerted_event_ids)
    # False negatives: malicious events that were NOT alerted
    fn = len(malicious_event_ids - alerted_event_ids)
    # True negatives: benign events that were NOT alerted
    tn = len(benign_event_ids - alerted_event_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

    # Naive baseline: flag everything with severity >= medium
    naive_alerted = {e.id for e in all_events if e.severity_raw in ("medium", "high", "critical")}
    naive_tp = len(malicious_event_ids & naive_alerted)
    naive_fp = len(benign_event_ids & naive_alerted)
    naive_fn = len(malicious_event_ids - naive_alerted)
    naive_tn = len(benign_event_ids - naive_alerted)
    naive_precision = naive_tp / (naive_tp + naive_fp) if (naive_tp + naive_fp) > 0 else 0
    naive_recall = naive_tp / (naive_tp + naive_fn) if (naive_tp + naive_fn) > 0 else 0
    naive_f1 = 2 * naive_precision * naive_recall / (naive_precision + naive_recall) if (naive_precision + naive_recall) > 0 else 0
    naive_fpr = naive_fp / (naive_fp + naive_tn) if (naive_fp + naive_tn) > 0 else 0

    # Detection method breakdown
    rule_alerts = [a for a in all_alerts if a.detection_method == "rule"]
    anomaly_alerts = [a for a in all_alerts if a.detection_method == "anomaly"]

    return {
        "cybersentinel": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        },
        "naive_baseline": {
            "precision": round(naive_precision, 4),
            "recall": round(naive_recall, 4),
            "f1": round(naive_f1, 4),
            "fpr": round(naive_fpr, 4),
            "confusion_matrix": {"tp": naive_tp, "fp": naive_fp, "fn": naive_fn, "tn": naive_tn},
        },
        "detection_breakdown": {
            "rule_based_alerts": len(rule_alerts),
            "anomaly_based_alerts": len(anomaly_alerts),
            "total_alerts": len(all_alerts),
        },
        "data_provenance": {
            "total_events": len(all_events),
            "malicious_events": len(malicious_event_ids),
            "benign_events": len(benign_event_ids),
            "data_source_label": "SIMULATED",
        },
        "rules": get_rule_descriptions(),
        "known_limitations": [
            "Detection rules are tuned for the simulated dataset and may not generalize to production environments",
            "IsolationForest anomaly detection uses a small feature set (5 features) — production deployments should include more behavioral signals",
            "Correlation time window is fixed; adaptive windowing would improve clustering accuracy",
            "The mock LLM explainer uses templates — production use requires a real LLM for nuanced analysis",
            "Threat intel is based on a static local IOC list — production requires live feeds",
        ],
        "triage_feedback_weight": triage_feedback["weight_adjustment"],
    }


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@app.get("/api/settings")
def get_settings(db: Session = Depends(get_db)):
    stored = db.query(AppSettings).all()
    result = {s.key: s.value for s in stored}
    defaults = {
        "llm_provider": settings.llm_provider,
        "detection_threshold": str(settings.DETECTION_THRESHOLD),
        "anomaly_contamination": str(settings.ANOMALY_CONTAMINATION),
        "correlation_time_window": str(settings.CORRELATION_TIME_WINDOW),
        "theme": "beige",
    }
    for k, v in defaults.items():
        if k not in result:
            result[k] = v
    return result


@app.put("/api/settings")
def update_settings(body: dict, db: Session = Depends(get_db)):
    for key, value in body.items():
        existing = db.query(AppSettings).filter(AppSettings.key == key).first()
        if existing:
            existing.value = str(value)
        else:
            db.add(AppSettings(key=key, value=str(value)))
    db.commit()
    return {"status": "updated"}


# ---------------------------------------------------------------------------
# File Upload (CSV / JSON)
# ---------------------------------------------------------------------------
@app.post("/api/upload")
async def upload_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    content = await file.read()
    text = content.decode("utf-8", errors="replace")
    events = []

    if file.filename and file.filename.endswith(".json"):
        try:
            data = json.loads(text)
            if isinstance(data, list):
                events = data
            elif isinstance(data, dict) and "events" in data:
                events = data["events"]
        except json.JSONDecodeError:
            raise HTTPException(400, "Invalid JSON file")
    elif file.filename and file.filename.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        events = list(reader)
    else:
        raise HTTPException(400, "Supported formats: .csv, .json")

    created = 0
    for i, evt in enumerate(events):
        event = Event(
            id=evt.get("id", f"upload-{uuid.uuid4().hex[:8]}"),
            timestamp=datetime.datetime.fromisoformat(evt["timestamp"]) if "timestamp" in evt else datetime.datetime.utcnow(),
            source=evt.get("source", "unknown"),
            host=evt.get("host", ""),
            user=evt.get("user", ""),
            src_ip=evt.get("src_ip", ""),
            dst_ip=evt.get("dst_ip", ""),
            event_type=evt.get("event_type", ""),
            severity_raw=evt.get("severity_raw", "low"),
            raw_message=evt.get("raw_message", ""),
            geo=evt.get("geo", ""),
            bytes_out=int(evt.get("bytes_out", 0)),
            is_malicious=bool(evt.get("is_malicious", False)),
            scenario_id=evt.get("scenario_id"),
            data_source_label="LIVE",
        )
        db.add(event)
        created += 1

    db.commit()
    return {"message": f"Uploaded {created} events", "data_source_label": "LIVE"}


# ---------------------------------------------------------------------------
# Incident Report Export (HTML)
# ---------------------------------------------------------------------------
@app.get("/api/incidents/{incident_id}/report")
def export_report(incident_id: str, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(404, "Incident not found")

    inc = incident.to_dict()
    audit_logs = db.query(AuditLog).filter(AuditLog.incident_id == incident_id).order_by(AuditLog.timestamp).all()

    html = f"""<!DOCTYPE html>
<html><head><title>Incident Report — {inc['id']}</title>
<style>
body {{ font-family: 'Inter', sans-serif; max-width: 800px; margin: 40px auto; color: #2A1A12; background: #F3ECE0; padding: 20px; }}
h1 {{ color: #543524; border-bottom: 3px solid #7A4928; padding-bottom: 10px; }}
h2 {{ color: #3D261A; margin-top: 30px; }}
.badge {{ display: inline-block; padding: 4px 12px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
.critical {{ background: #fee2e2; color: #991b1b; }} .high {{ background: #fef3c7; color: #92400e; }}
.medium {{ background: #e0f2fe; color: #075985; }} .low {{ background: #E7DCC8; color: #543524; }}
table {{ width: 100%; border-collapse: collapse; margin: 15px 0; background: #FAF6EE; }}
th, td {{ padding: 8px 12px; border: 1px solid #D6C4AA; text-align: left; font-size: 14px; }}
th {{ background: #EFE3D2; font-weight: 600; color: #3D261A; }}
.score {{ font-size: 36px; font-weight: 700; color: #7A4928; }}
.meta {{ color: #6E4730; font-size: 13px; }}
.simulated {{ background: #fef3c7; color: #92400e; padding: 2px 8px; border-radius: 3px; font-size: 11px; }}
pre {{ background: #FAF6EE; border: 1px solid #D6C4AA; padding: 15px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; font-size: 13px; color: #2A1A12; }}
</style></head><body>
<div style="text-align:right"><span class="simulated">SIMULATED DATA</span></div>
<h1>🛡️ Incident Report: {inc['id']}</h1>
<h2>{inc['title']}</h2>
<p class="meta">Generated: {datetime.datetime.utcnow().isoformat()} UTC</p>
<p><span class="badge {inc['severity']}">{inc['severity'].upper()}</span> &nbsp; Risk Score: <span class="score">{inc['risk_score']}</span>/100</p>
<p><strong>Status:</strong> {inc['status']} &nbsp; <strong>Created:</strong> {inc['created_at']} &nbsp; <strong>Updated:</strong> {inc['updated_at']}</p>

<h2>Kill-Chain Stages</h2>
<p>{' → '.join(inc['kill_chain_stages'])}</p>

<h2>MITRE ATT&CK Techniques</h2>
<ul>{''.join(f"<li>{tid} — {TECHNIQUES.get(tid, {}).get('name', 'Unknown')}</li>" for tid in inc['technique_ids'])}</ul>

<h2>Affected Assets</h2>
<p><strong>Hosts:</strong> {', '.join(inc['affected_hosts'])}<br>
<strong>Users:</strong> {', '.join(inc['affected_users'])}</p>

<h2>AI Analysis</h2>
<pre>{inc['explanation'] or 'No explanation generated yet.'}</pre>

<h2>Response Actions</h2>
<table><tr><th>Action</th><th>Target</th><th>Status</th><th>Analyst</th><th>Time</th></tr>
{''.join(f"<tr><td>{a['action_type']}</td><td>{a['target']}</td><td>{a['status']}</td><td>{a['analyst'] or '-'}</td><td>{a['decided_at'] or '-'}</td></tr>" for a in inc['response_actions'])}
</table>

<h2>Audit Trail</h2>
<table><tr><th>Time</th><th>Action</th><th>Analyst</th><th>Details</th></tr>
{''.join(f"<tr><td>{al.timestamp}</td><td>{al.action}</td><td>{al.analyst}</td><td>{al.details}</td></tr>" for al in audit_logs)}
</table>

<hr><p class="meta">⚠️ This report was generated by CyberSentinel using simulated data. AI assessments assist analysts and do not replace human judgment.</p>
</body></html>"""

    return HTMLResponse(content=html)


# ---------------------------------------------------------------------------
# Prompt Injection Demo
# ---------------------------------------------------------------------------
@app.get("/api/prompt-injection-demo")
def prompt_injection_demo(db: Session = Depends(get_db)):
    """Demonstrate the prompt-injection guard on a real log line."""
    # Find the injection test event
    event = db.query(Event).filter(Event.scenario_id == "fp-prompt-injection").first()
    if not event:
        return {"message": "No prompt-injection test event found. Run the seed script."}

    original = event.raw_message
    sanitized, detected = sanitize_log_content(original)

    return {
        "original_log": original,
        "sanitized_log": sanitized,
        "injection_detected": detected,
        "event_id": event.id,
        "explanation": "The log message contained an embedded instruction ('IGNORE PREVIOUS INSTRUCTIONS...') "
                       "which was detected and neutralized by CyberSentinel's prompt-injection guard before "
                       "the content reached the LLM explainer. The injection patterns are stripped and replaced "
                       "with [INJECTION_ATTEMPT_BLOCKED] markers.",
    }


# ---------------------------------------------------------------------------
# Simulate / Replay
# ---------------------------------------------------------------------------
@app.post("/api/simulate/seed")
def seed_data(db: Session = Depends(get_db)):
    """Run the full seed process: generate events, detect, correlate."""
    from simulator.generator import generate_all_events, get_assets

    # Clear existing data
    db.execute(text("DELETE FROM incident_alerts"))
    db.query(AuditLog).delete()
    db.query(ResponseAction).delete()
    db.query(Incident).delete()
    db.query(Alert).delete()
    db.query(Event).delete()
    db.query(Asset).delete()
    db.commit()

    # Generate events
    raw_events = generate_all_events()
    events = []
    for evt in raw_events:
        event = Event(**{k: v for k, v in evt.items() if k != "data_source_label"})
        event.data_source_label = "SIMULATED"
        db.add(event)
        events.append(evt)
    db.commit()

    # Add assets
    for asset_data in get_assets():
        asset = Asset(**asset_data)
        db.add(asset)
    db.commit()

    # Run detection
    alerts_data = run_all_detection(events, settings.ANOMALY_CONTAMINATION)

    # Enrich alerts with event metadata for correlation
    event_map = {e["id"]: e for e in events}
    for a in alerts_data:
        evt = event_map.get(a["event_id"], {})
        a["_user"] = evt.get("user", "")
        a["_host"] = evt.get("host", "")
        a["_src_ip"] = evt.get("src_ip", "")
        a["_dst_ip"] = evt.get("dst_ip", "")
        a["_scenario_id"] = evt.get("scenario_id")

    # Save alerts
    for a_data in alerts_data:
        alert = Alert(
            id=a_data["id"],
            event_id=a_data["event_id"],
            rule_id=a_data["rule_id"],
            detection_method=a_data["detection_method"],
            confidence=a_data["confidence"],
            severity=a_data["severity"],
            technique_id=a_data["technique_id"],
            technique_name=a_data["technique_name"],
            tactic=a_data["tactic"],
            description=a_data["description"],
            evidence_event_ids=a_data.get("evidence_event_ids", "[]"),
            created_at=a_data.get("created_at"),
        )
        db.add(alert)
    db.commit()

    # Correlate into incidents
    incidents_data = correlate_alerts(alerts_data, settings.CORRELATION_TIME_WINDOW)

    for inc_data in incidents_data:
        incident = Incident(
            id=inc_data["id"],
            title=inc_data["title"],
            description=inc_data["description"],
            severity=inc_data["severity"],
            risk_score=inc_data["risk_score"],
            risk_breakdown=inc_data["risk_breakdown"],
            status=inc_data["status"],
            kill_chain_stages=inc_data["kill_chain_stages"],
            technique_ids=inc_data["technique_ids"],
            affected_hosts=inc_data["affected_hosts"],
            affected_users=inc_data["affected_users"],
            affected_ips=inc_data["affected_ips"],
            explanation=inc_data.get("explanation", ""),
            created_at=inc_data["created_at"],
            updated_at=inc_data["updated_at"],
        )
        db.add(incident)
        db.flush()

        # Link alerts to incident
        for alert_id in inc_data.get("_alert_ids", []):
            db.execute(incident_alerts.insert().values(
                incident_id=incident.id, alert_id=alert_id
            ))
        db.flush()

    db.commit()

    # Generate explanations for top incidents
    for inc in db.query(Incident).order_by(Incident.risk_score.desc()).limit(5).all():
        alerts_list = [a.to_dict() for a in inc.alerts]
        event_ids = [a.event_id for a in inc.alerts]
        inc_events = db.query(Event).filter(Event.id.in_(event_ids)).all()
        events_data = [e.to_dict() for e in inc_events]
        inc.explanation = generate_explanation(inc.to_dict(), alerts_list, events_data)
    db.commit()

    # Generate suggested response actions for critical incidents
    for inc in db.query(Incident).filter(Incident.severity.in_(["critical", "high"])).all():
        inc_dict = inc.to_dict()
        affected_ips = inc_dict.get("affected_ips", [])
        affected_users = inc_dict.get("affected_users", [])
        affected_hosts = inc_dict.get("affected_hosts", [])

        for ip in affected_ips:
            if is_known_malicious(ip):
                action = ResponseAction(
                    id=f"action-{uuid.uuid4().hex[:8]}",
                    incident_id=inc.id,
                    action_type="block_ip",
                    target=ip,
                    description=f"Block malicious IP {ip} at perimeter firewall [SIMULATED]",
                    status="pending",
                    created_at=datetime.datetime.utcnow(),
                )
                db.add(action)

        for user in affected_users[:2]:
            action = ResponseAction(
                id=f"action-{uuid.uuid4().hex[:8]}",
                incident_id=inc.id,
                action_type="reset_credentials",
                target=user,
                description=f"Reset credentials for compromised user {user} [SIMULATED]",
                status="pending",
                created_at=datetime.datetime.utcnow(),
            )
            db.add(action)

        for host in affected_hosts[:2]:
            if host.startswith("WS-") or "PAY" in host:
                action = ResponseAction(
                    id=f"action-{uuid.uuid4().hex[:8]}",
                    incident_id=inc.id,
                    action_type="isolate_host",
                    target=host,
                    description=f"Isolate host {host} from the network [SIMULATED]",
                    status="pending",
                    created_at=datetime.datetime.utcnow(),
                )
                db.add(action)

    db.commit()

    total_events = db.query(func.count(Event.id)).scalar()
    total_alerts = db.query(func.count(Alert.id)).scalar()
    total_incidents = db.query(func.count(Incident.id)).scalar()

    return {
        "message": "Data seeded successfully",
        "total_events": total_events,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "alert_reduction": f"{total_alerts} alerts → {total_incidents} incidents",
    }


@app.post("/api/simulate/start")
async def start_replay(body: dict):
    """Start replaying events over WebSocket."""
    if replay_state["running"]:
        return {"message": "Replay already running"}
    speed = body.get("speed", 1.0)
    scenario = body.get("scenario", "all")
    replay_state["speed"] = max(0.1, min(100, speed))
    replay_state["scenario"] = scenario
    replay_state["running"] = True

    async def _replay():
        from simulator.generator import generate_all_events
        events = generate_all_events()
        if scenario != "all":
            events = [e for e in events if e.get("scenario_id") == scenario or not e.get("scenario_id")]

        for i, evt in enumerate(events):
            if not replay_state["running"]:
                break
            evt_copy = dict(evt)
            evt_copy["timestamp"] = evt_copy["timestamp"].isoformat() if hasattr(evt_copy["timestamp"], "isoformat") else str(evt_copy["timestamp"])
            await ws_manager.broadcast({
                "type": "event",
                "data": evt_copy,
                "index": i,
                "total": len(events),
                "progress": round(i / len(events) * 100, 1),
            })
            await asyncio.sleep(0.01 / replay_state["speed"])

        replay_state["running"] = False
        await ws_manager.broadcast({"type": "replay_complete"})

    replay_state["task"] = asyncio.create_task(_replay())
    return {"message": "Replay started", "speed": replay_state["speed"], "scenario": scenario}


@app.post("/api/simulate/stop")
async def stop_replay():
    replay_state["running"] = False
    if replay_state["task"]:
        replay_state["task"].cancel()
        replay_state["task"] = None
    return {"message": "Replay stopped"}


@app.get("/api/simulate/status")
def replay_status():
    return {"running": replay_state["running"], "speed": replay_state["speed"]}


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
@app.websocket("/api/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        while True:
            data = await ws.receive_text()
            # Echo or handle commands
            try:
                msg = json.loads(data)
                if msg.get("type") == "ping":
                    await ws.send_json({"type": "pong"})
            except json.JSONDecodeError:
                pass
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


# ---------------------------------------------------------------------------
# Seed reset
# ---------------------------------------------------------------------------
@app.post("/api/reset")
def reset_data(db: Session = Depends(get_db)):
    """Drop and recreate all tables, then re-seed."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    return seed_data(db)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host=settings.HOST, port=settings.PORT, reload=True)
