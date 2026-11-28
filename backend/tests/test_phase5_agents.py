import time
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_phase5_langgraph_multi_agent_investigation():
    sample_path = (
        Path(__file__).resolve().parents[2]
        / "sample_logs"
        / "brute_force_sample.csv"
    )
    with TestClient(app) as client:
        analyst_token = _login(client, "analyst", "Analyst@CyberMind2026!")
        headers = {"Authorization": f"Bearer {analyst_token}"}

        # 1. Upload sample logs first
        with open(sample_path, "rb") as f:
            up = client.post(
                "/api/logs/upload",
                headers=headers,
                files={"file": ("brute_force_sample.csv", f, "text/csv")},
            )
        assert up.status_code == 200
        batch_id = up.json()["batch_id"]

        # 2. Submit multi-agent investigation
        sub = client.post(
            "/api/investigations",
            headers=headers,
            json={
                "request": "Investigate potential SSH brute-force and port scan activity",
                "batch_id": batch_id,
            },
        )
        assert sub.status_code == 202, sub.text
        inv_id = sub.json()["investigation_id"]

        # 3. Poll progress until completed
        status_val = "running"
        for _ in range(30):
            prog = client.get(f"/api/investigations/{inv_id}/progress", headers=headers)
            assert prog.status_code == 200
            status_val = prog.json()["status"]
            if status_val in {"completed", "failed"}:
                break
            time.sleep(0.2)

        assert status_val == "completed"

        # 4. Verify plan, all 6 required finding fields, and all 7 agents
        detail = client.get(f"/api/investigations/{inv_id}", headers=headers).json()
        assert len(detail["plan"]) >= 5
        finding = detail["finding"]
        for field in (
            "what_happened",
            "supporting_evidence",
            "why_suspicious",
            "confidence_level",
            "possible_false_positives",
            "recommended_next_steps",
        ):
            assert finding.get(field), f"Missing required finding field: {field}"

        agents_resp = client.get(f"/api/investigations/{inv_id}/agents", headers=headers).json()
        agent_records = agents_resp["agent_records"]
        expected_agents = {
            "orchestrator",
            "threat_detection",
            "log_analysis",
            "threat_intelligence",
            "investigation",
            "verification",
            "ethics_policy",
        }
        assert expected_agents.issubset(set(agent_records.keys()))
        for name in expected_agents:
            rec = agent_records[name]
            assert rec["name"] == name
            assert rec["description"]
            assert rec["status"] == "completed"
            assert rec["assigned_task"]
            assert isinstance(rec["execution_history"], list) and len(rec["execution_history"]) >= 1

        # 5. Verify graph visualization payload
        graph = client.get(f"/api/investigations/{inv_id}/graph", headers=headers).json()
        assert len(graph["nodes"]) == 7
        assert len(graph["edges"]) == 8
        assert all(n["status"] == "completed" for n in graph["nodes"])
