from fastapi.testclient import TestClient
from app.core.policy import FORBIDDEN_ACTIONS
from app.main import app


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "access_token" in data
    return data["access_token"]


def test_phase2_foundation():
    with TestClient(app) as client:
        # 1. Login for admin, analyst, viewer + bad password rejected
        bad_resp = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "wrong-password"},
        )
        assert bad_resp.status_code == 401

        admin_token = _login(client, "admin", "Admin@CyberMind2026!")
        analyst_token = _login(client, "analyst", "Analyst@CyberMind2026!")
        viewer_token = _login(client, "viewer", "Viewer@CyberMind2026!")

        # 2. Viewer denied on an admin route
        viewer_admin_resp = client.get(
            "/api/ethics/admin-only-check",
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert viewer_admin_resp.status_code == 403

        admin_ok_resp = client.get(
            "/api/ethics/admin-only-check",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert admin_ok_resp.status_code == 200
        assert admin_ok_resp.json()["status"] == "ok"

        # 3. Forbidden actions denied even for admin
        for action in sorted(FORBIDDEN_ACTIONS):
            policy_resp = client.post(
                "/api/auth/policy-check",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={"action": action, "resource": "192.168.1.50"},
            )
            assert policy_resp.status_code == 200
            body = policy_resp.json()
            assert body["allow"] is False
            assert "permanently forbidden" in body["reason"].lower()

        # Analyst permitted to run investigation
        allowed_resp = client.post(
            "/api/auth/policy-check",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"action": "run_investigation", "resource": "log_batch_1"},
        )
        assert allowed_resp.status_code == 200
        assert allowed_resp.json()["allow"] is True

        # 4. Audit chain verifies intact
        verify_resp = client.get(
            "/api/ethics/audit/verify",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert verify_resp.status_code == 200
        verify_data = verify_resp.json()
        assert verify_data["valid"] is True
        assert verify_data["total_entries"] >= 1
        assert verify_data["broken_at_seq"] is None
