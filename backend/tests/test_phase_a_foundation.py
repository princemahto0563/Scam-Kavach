from pathlib import Path
from fastapi.testclient import TestClient
from app.config import Settings
from app.main import create_app


def make_test_client(tmp_path: Path) -> TestClient:
    settings = Settings(sqlite_db_path=str(tmp_path / "test_history.db"))
    app = create_app(settings)
    return TestClient(app)


def test_health_endpoint(tmp_path: Path) -> None:
    with make_test_client(tmp_path) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["ruleEngine"] == "active"
        assert data["mlStatus"] == "active"
        assert data["zeroFetchPolicy"] == "enforced"
        assert data["sqliteReady"] is True


def test_phase_a_analyze_and_sqlite_history_roundtrip(tmp_path: Path) -> None:
    with make_test_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={"input": "Hello team, meeting at 10 AM.", "language": "en"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == "SAFE"
        assert body["scoreType"] == "heuristic_rule_score"
        assert body["mlStatus"]["status"] == "active"

        hist = client.get("/api/v1/history")
        assert hist.status_code == 200
        hist_data = hist.json()
        assert hist_data["total"] == 1
        assert hist_data["items"][0]["id"] == body["id"]


def test_input_validation_rejects_short_and_long_payloads(tmp_path: Path) -> None:
    with make_test_client(tmp_path) as client:
        too_short = client.post("/api/v1/analyze", json={"input": "hi", "language": "en"})
        assert too_short.status_code == 422

        too_long = client.post("/api/v1/analyze", json={"input": "a" * 2001, "language": "en"})
        assert too_long.status_code == 422
