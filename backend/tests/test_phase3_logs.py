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


def test_phase3_upload_and_brute_force_detection():
    sample_path = (
        Path(__file__).resolve().parents[2]
        / "sample_logs"
        / "brute_force_sample.csv"
    )
    assert sample_path.exists(), f"Missing sample log: {sample_path}"

    with TestClient(app) as client:
        analyst_token = _login(client, "analyst", "Analyst@CyberMind2026!")
        viewer_token = _login(client, "viewer", "Viewer@CyberMind2026!")

        # 1. Viewer cannot upload logs
        with open(sample_path, "rb") as f:
            viewer_resp = client.post(
                "/api/logs/upload",
                headers={"Authorization": f"Bearer {viewer_token}"},
                files={"file": ("brute_force_sample.csv", f, "text/csv")},
            )
        assert viewer_resp.status_code == 403

        # 2. Invalid file extension rejected
        bad_resp = client.post(
            "/api/logs/upload",
            headers={"Authorization": f"Bearer {analyst_token}"},
            files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        )
        assert bad_resp.status_code == 400

        # 3. Upload sample brute-force CSV as analyst
        with open(sample_path, "rb") as f:
            upload_resp = client.post(
                "/api/logs/upload",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={"file": ("brute_force_sample.csv", f, "text/csv")},
            )
        assert upload_resp.status_code == 200, upload_resp.text
        upload_data = upload_resp.json()
        assert upload_data["total_events"] == 25
        assert upload_data["detections_count"] > 0
        assert upload_data["high_or_critical_count"] > 0
        assert upload_data["data_label"] == "DEMO DATA"

        # 4. Filter detections for brute_force
        det_resp = client.get(
            "/api/detections?search=brute_force",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert det_resp.status_code == 200
        detections = det_resp.json()
        assert len(detections) >= 1
        top = detections[0]
        assert "brute_force" in top["rule_hits"]
        assert top["severity"] in {"high", "critical"}
        assert top["data_label"] == "DEMO DATA"
        assert top["evidence"]
        assert top["explanation"]
