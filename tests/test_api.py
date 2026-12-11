"""API and WebSocket endpoint tests using FastAPI TestClient."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from fastapi.testclient import TestClient
from backend.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_stats(client):
    r = client.get("/api/stats")
    assert r.status_code == 200
    data = r.json()
    assert data["total_events"] > 0
    assert data["total_alerts"] > 0
    assert data["total_incidents"] > 0
    assert data["alert_reduction_pct"] > 0


def test_events_and_alerts(client):
    r_evt = client.get("/api/events?limit=5")
    assert r_evt.status_code == 200
    assert len(r_evt.json()["events"]) == 5

    r_alt = client.get("/api/alerts?limit=5")
    assert r_alt.status_code == 200
    assert len(r_alt.json()["alerts"]) == 5


def test_incidents_detail_graph_explanation_report(client):
    r_list = client.get("/api/incidents?limit=5")
    assert r_list.status_code == 200
    incidents = r_list.json()["incidents"]
    assert len(incidents) > 0
    inc_id = incidents[0]["id"]

    r_det = client.get(f"/api/incidents/{inc_id}")
    assert r_det.status_code == 200

    r_graph = client.get(f"/api/incidents/{inc_id}/graph")
    assert r_graph.status_code == 200
    graph = r_graph.json()
    assert "nodes" in graph and "edges" in graph
    assert len(graph["nodes"]) > 0

    r_expl = client.get(f"/api/incidents/{inc_id}/explanation")
    assert r_expl.status_code == 200
    assert "[evt-" in r_expl.json()["explanation"]

    r_rep = client.get(f"/api/incidents/{inc_id}/report")
    assert r_rep.status_code == 200
    assert "text/html" in r_rep.headers["content-type"]
    assert inc_id in r_rep.text


def test_transparency_and_why_not_flagged(client):
    r_tr = client.get("/api/transparency")
    assert r_tr.status_code == 200
    tr = r_tr.json()
    assert "cybersentinel" in tr
    assert "naive_baseline" in tr
    assert 0 <= tr["cybersentinel"]["precision"] <= 1
    assert 0 <= tr["cybersentinel"]["recall"] <= 1

    r_wnf = client.get("/api/why-not-flagged")
    assert r_wnf.status_code == 200
    assert len(r_wnf.json()) > 0


def test_prompt_injection_demo_endpoint(client):
    r = client.get("/api/prompt-injection-demo")
    assert r.status_code == 200
    data = r.json()
    assert data["injection_detected"] is True
    assert "[INJECTION_ATTEMPT_BLOCKED]" in data["sanitized_log"]


def test_hunt_and_phishing(client):
    r_hunt = client.post("/api/hunt", json={"query": "phishing emails"})
    assert r_hunt.status_code == 200
    assert r_hunt.json()["total"] > 0

    r_phish = client.post(
        "/api/phishing/analyze",
        json={
            "headers": "From: admin@paypall-verify.xyz\nSPF=fail DKIM=fail",
            "body": "URGENT: Verify immediately at https://paypall-verify.xyz/login",
        },
    )
    assert r_phish.status_code == 200
    assert r_phish.json()["verdict"] == "malicious"


def test_assets_mitre_iocs_settings_audit(client):
    assert client.get("/api/assets").status_code == 200
    assert client.get("/api/threat-intel/iocs").status_code == 200
    assert len(client.get("/api/mitre/techniques").json()) >= 30
    assert client.get("/api/settings").status_code == 200
    assert client.get("/api/audit").status_code == 200


def test_websocket_ping(client):
    with client.websocket_connect("/api/ws") as ws:
        ws.send_json({"type": "ping"})
        data = ws.receive_json()
        assert data == {"type": "pong"}
