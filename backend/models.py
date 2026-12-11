"""SQLAlchemy ORM models for CyberSentinel."""
import datetime
import json
from sqlalchemy import (
    Column, String, Float, Integer, Boolean, DateTime, Text, ForeignKey, Table,
)
from sqlalchemy.orm import relationship
from backend.database import Base


# ---------- Association tables ----------
incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column("incident_id", String, ForeignKey("incidents.id"), primary_key=True),
    Column("alert_id", String, ForeignKey("alerts.id"), primary_key=True),
)


# ---------- Helpers for JSON columns in SQLite ----------
class JSONEncodedList(Text):
    """Stores a Python list as a JSON string in SQLite."""
    pass


def _json_col():
    return Column(Text, default="[]")


# ---------- Models ----------
class Event(Base):
    __tablename__ = "events"
    id = Column(String, primary_key=True)                 # evt-00001
    timestamp = Column(DateTime, index=True)
    source = Column(String, index=True)                   # auth|network|endpoint|email
    host = Column(String, index=True)
    user = Column(String, index=True)
    src_ip = Column(String, index=True)
    dst_ip = Column(String)
    event_type = Column(String, index=True)
    severity_raw = Column(String)                         # low|medium|high|critical
    raw_message = Column(Text)
    geo = Column(String)
    bytes_out = Column(Integer, default=0)
    is_malicious = Column(Boolean, default=False)         # ground-truth label
    scenario_id = Column(String, nullable=True)           # attack-scenario tag
    data_source_label = Column(String, default="SIMULATED")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "host": self.host,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "event_type": self.event_type,
            "severity_raw": self.severity_raw,
            "raw_message": self.raw_message,
            "geo": self.geo,
            "bytes_out": self.bytes_out,
            "is_malicious": self.is_malicious,
            "scenario_id": self.scenario_id,
            "data_source_label": self.data_source_label,
        }


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(String, primary_key=True)                 # alert-00001
    event_id = Column(String, ForeignKey("events.id"))
    rule_id = Column(String)
    detection_method = Column(String)                     # rule | anomaly
    confidence = Column(Float)
    severity = Column(String)
    technique_id = Column(String)                         # e.g. T1566
    technique_name = Column(String)
    tactic = Column(String)
    description = Column(Text)
    is_true_positive = Column(Boolean, nullable=True)     # set after analyst feedback
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    evidence_event_ids = Column(Text, default="[]")       # JSON list of event IDs

    event = relationship("Event", lazy="joined")
    incidents = relationship("Incident", secondary=incident_alerts, back_populates="alerts")

    def get_evidence_ids(self):
        try:
            return json.loads(self.evidence_event_ids or "[]")
        except Exception:
            return []

    def to_dict(self):
        return {
            "id": self.id,
            "event_id": self.event_id,
            "rule_id": self.rule_id,
            "detection_method": self.detection_method,
            "confidence": self.confidence,
            "severity": self.severity,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "description": self.description,
            "is_true_positive": self.is_true_positive,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "evidence_event_ids": self.get_evidence_ids(),
            "event": self.event.to_dict() if self.event else None,
        }


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(String, primary_key=True)                 # inc-001
    title = Column(String)
    description = Column(Text)
    severity = Column(String)
    risk_score = Column(Float)
    risk_breakdown = Column(Text, default="{}")           # JSON
    status = Column(String, default="open")               # open|investigating|resolved|false_positive
    kill_chain_stages = Column(Text, default="[]")        # JSON list
    technique_ids = Column(Text, default="[]")            # JSON list
    affected_hosts = Column(Text, default="[]")           # JSON list
    affected_users = Column(Text, default="[]")           # JSON list
    affected_ips = Column(Text, default="[]")             # JSON list
    explanation = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    alerts = relationship("Alert", secondary=incident_alerts, back_populates="incidents", lazy="joined")
    response_actions = relationship("ResponseAction", back_populates="incident", lazy="joined")

    def _load(self, field):
        try:
            return json.loads(getattr(self, field) or "[]")
        except Exception:
            return []

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "risk_breakdown": json.loads(self.risk_breakdown or "{}"),
            "status": self.status,
            "kill_chain_stages": self._load("kill_chain_stages"),
            "technique_ids": self._load("technique_ids"),
            "affected_hosts": self._load("affected_hosts"),
            "affected_users": self._load("affected_users"),
            "affected_ips": self._load("affected_ips"),
            "explanation": self.explanation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "alert_count": len(self.alerts) if self.alerts else 0,
            "alerts": [a.to_dict() for a in self.alerts] if self.alerts else [],
            "response_actions": [r.to_dict() for r in self.response_actions] if self.response_actions else [],
        }


class Asset(Base):
    __tablename__ = "assets"
    id = Column(String, primary_key=True)
    hostname = Column(String, unique=True)
    ip_address = Column(String)
    asset_type = Column(String)                           # workstation|server|network
    criticality = Column(Integer)                         # 1-10
    owner = Column(String)
    department = Column(String)
    os_info = Column(String)

    def to_dict(self):
        return {
            "id": self.id,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "asset_type": self.asset_type,
            "criticality": self.criticality,
            "owner": self.owner,
            "department": self.department,
            "os_info": self.os_info,
        }


class ResponseAction(Base):
    __tablename__ = "response_actions"
    id = Column(String, primary_key=True)
    incident_id = Column(String, ForeignKey("incidents.id"))
    action_type = Column(String)                          # block_ip|disable_account|isolate_host|reset_credentials
    target = Column(String)
    description = Column(Text)
    status = Column(String, default="pending")            # pending|approved|rejected
    analyst = Column(String, nullable=True)
    decided_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    incident = relationship("Incident", back_populates="response_actions")

    def to_dict(self):
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "action_type": self.action_type,
            "target": self.target,
            "description": self.description,
            "status": self.status,
            "analyst": self.analyst,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AuditLog(Base):
    __tablename__ = "audit_log"
    id = Column(String, primary_key=True)
    action = Column(String)
    incident_id = Column(String, nullable=True)
    action_id = Column(String, nullable=True)
    analyst = Column(String)
    details = Column(Text)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "action": self.action,
            "incident_id": self.incident_id,
            "action_id": self.action_id,
            "analyst": self.analyst,
            "details": self.details,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class AppSettings(Base):
    __tablename__ = "app_settings"
    key = Column(String, primary_key=True)
    value = Column(Text)

    def to_dict(self):
        return {"key": self.key, "value": self.value}
