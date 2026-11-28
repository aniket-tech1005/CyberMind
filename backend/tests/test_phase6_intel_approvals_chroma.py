import asyncio
import time
from pathlib import Path
from fastapi.testclient import TestClient
from app.db.chroma import index_incident_summary, search_similar_incidents
from app.main import app
from app.services.threat_intel import lookup_threat_intel


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_phase6_intel_approvals_and_chroma():
    # 1. Threat intel returns "no intel available" and "Unverified observation" when no API key exists
    intel = asyncio.run(lookup_threat_intel(["203.0.113.45"]))
    assert intel["status"] == "no intel available"
    assert intel["provenance"] == "Unverified observation"
    assert "no intel available" in intel["message"].lower()

    # 2. ChromaDB indexes and searches past incident summaries
    index_incident_summary(
        incident_id="rep_demo_bruteforce_001",
        summary_text="SSH brute-force credential stuffing against admin_svc from 203.0.113.45",
        metadata={"severity": "high", "data_label": "DEMO DATA"},
    )
    matches = search_similar_incidents("SSH brute force login attempt", top_k=3)
    assert len(matches) >= 1
    assert any(m["incident_id"] == "rep_demo_bruteforce_001" for m in matches)

    # 3. Approval workflow: viewer blocked, analyst can approve with reason, audit verifies
    sample_path = (
        Path(__file__).resolve().parents[2]
        / "sample_logs"
        / "brute_force_sample.csv"
    )
    with TestClient(app) as client:
        analyst_token = _login(client, "analyst", "Analyst@CyberMind2026!")
        viewer_token = _login(client, "viewer", "Viewer@CyberMind2026!")
        analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

        with open(sample_path, "rb") as f:
            up = client.post(
                "/api/logs/upload",
                headers=analyst_headers,
                files={"file": ("brute_force_sample.csv", f, "text/csv")},
            )
        assert up.status_code == 200
        batch_id = up.json()["batch_id"]

        inv = client.post(
            "/api/investigations",
            headers=analyst_headers,
            json={"request": "Investigate SSH brute force", "batch_id": batch_id},
        )
        assert inv.status_code == 202
        inv_id = inv.json()["investigation_id"]

        approval_id = ""
        for _ in range(30):
            prog = client.get(f"/api/investigations/{inv_id}/progress", headers=analyst_headers).json()
            if prog["status"] == "completed":
                approval_id = prog["approval_id"]
                break
            time.sleep(0.2)
        assert approval_id

        # Viewer is blocked (403) from approving
        viewer_decide = client.post(
            f"/api/approvals/{approval_id}/decide",
            headers=viewer_headers,
            json={"decision": "approve", "reason": "Viewer should not be able to approve"},
        )
        assert viewer_decide.status_code == 403

        # Analyst approves with reason
        analyst_decide = client.post(
            f"/api/approvals/{approval_id}/decide",
            headers=analyst_headers,
            json={"decision": "approve", "reason": "Confirmed brute-force pattern; escalating to SOC tier 2."},
        )
        assert analyst_decide.status_code == 200
        assert analyst_decide.json()["status"] == "approved"

        # Similar-incident endpoint works
        sim_resp = client.get("/api/incidents/similar?q=brute+force", headers=analyst_headers)
        assert sim_resp.status_code == 200
        assert len(sim_resp.json()["matches"]) >= 1

        # Audit chain still verifies
        verify_resp = client.get("/api/ethics/audit/verify", headers=analyst_headers)
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True
