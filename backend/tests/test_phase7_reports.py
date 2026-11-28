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


def test_phase7_report_generation_and_pdf_export():
    sample_path = (
        Path(__file__).resolve().parents[2]
        / "sample_logs"
        / "brute_force_sample.csv"
    )
    with TestClient(app) as client:
        analyst_token = _login(client, "analyst", "Analyst@CyberMind2026!")
        headers = {"Authorization": f"Bearer {analyst_token}"}

        with open(sample_path, "rb") as f:
            up = client.post(
                "/api/logs/upload",
                headers=headers,
                files={"file": ("brute_force_sample.csv", f, "text/csv")},
            )
        assert up.status_code == 200
        batch_id = up.json()["batch_id"]

        inv = client.post(
            "/api/investigations",
            headers=headers,
            json={"request": "Generate incident report for brute force", "batch_id": batch_id},
        )
        assert inv.status_code == 202
        inv_id = inv.json()["investigation_id"]

        for _ in range(30):
            prog = client.get(f"/api/investigations/{inv_id}/progress", headers=headers).json()
            if prog["status"] == "completed":
                break
            time.sleep(0.2)

        # Generate report explicitly
        gen = client.post(
            "/api/reports/generate",
            headers=headers,
            json={"investigation_id": inv_id},
        )
        assert gen.status_code == 201, gen.text
        report = gen.json()
        report_id = report["report_id"]
        assert report["data_label"] == "DEMO DATA"
        assert len(report["agent_trail"]) == 7

        # List and fetch report
        listed = client.get("/api/reports", headers=headers)
        assert listed.status_code == 200
        assert any(r["report_id"] == report_id for r in listed.json())

        # Download PDF
        pdf_resp = client.get(f"/api/reports/{report_id}/pdf", headers=headers)
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"] == "application/pdf"
        assert pdf_resp.content.startswith(b"%PDF-")
        assert len(pdf_resp.content) > 1000
