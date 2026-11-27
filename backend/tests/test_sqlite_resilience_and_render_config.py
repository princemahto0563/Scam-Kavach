from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import threading
import time
from unittest.mock import patch
from fastapi.testclient import TestClient
import httpx
import yaml

from app.config import Settings
from app.db.history_store import HistoryStorageError, HistoryStore
from app.main import create_app
from app.schemas.scan import ScanRequest
from app.core.pipeline import run_analysis_pipeline


REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_client(db_path: Path, app_env: str = "test") -> TestClient:
    settings = Settings(app_env=app_env, sqlite_db_path=str(db_path))
    app = create_app(settings)
    return TestClient(app)


def test_fresh_sqlite_initialization_and_empty_history(tmp_path: Path) -> None:
    nested_db = tmp_path / "ephemeral" / "fresh_dir" / "scam_kavach_history.db"
    assert not nested_db.exists()

    with _make_client(nested_db) as client:
        assert nested_db.exists()

        health = client.get("/api/v1/health")
        assert health.status_code == 200
        h_body = health.json()
        assert h_body["status"] == "ok"
        assert h_body["sqliteReady"] is True
        assert h_body["storedHistoryCount"] == 0

        hist = client.get("/api/v1/history")
        assert hist.status_code == 200
        assert hist.json() == {"total": 0, "items": []}

        hist_filtered = client.get("/api/v1/history", params={"verdict": "DANGEROUS"})
        assert hist_filtered.status_code == 200
        assert hist_filtered.json() == {"total": 0, "items": []}


def test_ephemeral_database_reset_and_recreation_behavior(tmp_path: Path) -> None:
    db_path = tmp_path / "ephemeral.db"

    with _make_client(db_path) as client:
        first_scan = client.post(
            "/api/v1/analyze",
            json={
                "input": "Dear SBI Customer verify OTP at http://sbi-kyc-reset.xyz",
                "language": "en",
                "saveToHistory": True,
            },
        )
        assert first_scan.status_code == 200
        assert client.get("/api/v1/history").json()["total"] == 1

        # Simulate container restart / ephemeral filesystem wipe while API stays alive
        db_path.unlink()
        assert not db_path.exists()

        # History and health must recreate clean schema and return empty safely
        health_after_wipe = client.get("/api/v1/health")
        assert health_after_wipe.status_code == 200
        assert health_after_wipe.json()["sqliteReady"] is True
        assert health_after_wipe.json()["storedHistoryCount"] == 0

        hist_after_wipe = client.get("/api/v1/history")
        assert hist_after_wipe.status_code == 200
        assert hist_after_wipe.json() == {"total": 0, "items": []}

        # Truncate file to 0 bytes (empty file reset) and ensure schema self-heals on write
        db_path.write_bytes(b"")
        second_scan = client.post(
            "/api/v1/analyze",
            json={
                "input": "Urgent KYC blocked today at https://hdfc-kyc-verify.top/login",
                "language": "en",
                "saveToHistory": True,
            },
        )
        assert second_scan.status_code == 200
        hist_after_recreate = client.get("/api/v1/history")
        assert hist_after_recreate.status_code == 200
        assert hist_after_recreate.json()["total"] == 1
        assert hist_after_recreate.json()["items"][0]["id"] == second_scan.json()["id"]


def test_unavailable_sqlite_allows_startup_and_returns_controlled_errors(tmp_path: Path) -> None:
    # Point sqlite_db_path to an existing directory so SQLite open always raises OperationalError/IsADirectoryError
    unusable_db_path = tmp_path / "directory_collision_db"
    unusable_db_path.mkdir(parents=True, exist_ok=True)

    with _make_client(unusable_db_path) as client:
        # API startup & /health must succeed cleanly without crashing while reporting sqliteReady=False
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        h_body = health.json()
        assert h_body["status"] == "ok"
        assert h_body["ruleEngine"] == "active"
        assert h_body["sqliteReady"] is False
        assert h_body["storedHistoryCount"] == 0

        # History read/clear must fail with controlled 503 API error (no crash, no fake empty ok)
        hist_get = client.get("/api/v1/history")
        assert hist_get.status_code == 503
        assert "unavailable" in hist_get.json()["detail"].lower()

        hist_del = client.delete("/api/v1/history")
        assert hist_del.status_code == 503
        assert "unavailable" in hist_del.json()["detail"].lower()

        # Analyze with saveToHistory=True must return controlled 503 error (never fake SAFE or silently succeed)
        analyze_save = client.post(
            "/api/v1/analyze",
            json={"input": "https://sbi.co.in", "language": "en", "saveToHistory": True},
        )
        assert analyze_save.status_code == 503
        assert "safe" in analyze_save.json()["detail"].lower()

        # Stateless extension mode (saveToHistory=False) & Feature Phone SMS do not depend on SQLite
        analyze_stateless = client.post(
            "/api/v1/analyze",
            json={
                "input": "http://sbi-kyc-alert.xyz/verify",
                "language": "en",
                "saveToHistory": False,
            },
        )
        assert analyze_stateless.status_code == 200
        assert analyze_stateless.json()["verdict"] == "DANGEROUS"


def test_feature_phone_sms_preserves_non_persistence_privacy(tmp_path: Path) -> None:
    db_path = tmp_path / "privacy_history.db"
    with _make_client(db_path) as client:
        sms_resp = client.post(
            "/api/v1/feature-phone/analyze-sms",
            json={
                "message": "Your SBI YONO account will be blocked today. Call 9876543210 immediately.",
                "language": "en",
            },
        )
        assert sms_resp.status_code == 200
        assert sms_resp.json()["verdict"] in {"SUSPICIOUS", "DANGEROUS"}
        assert "9876543210" not in sms_resp.json()["scanResult"]["input"]

        # History must stay completely empty
        hist = client.get("/api/v1/history")
        assert hist.status_code == 200
        assert hist.json() == {"total": 0, "items": []}


def test_domain_intel_degrades_safely_when_sqlite_cache_unavailable(tmp_path: Path) -> None:
    unusable_db_path = tmp_path / "rdap_cache_collision"
    unusable_db_path.mkdir(parents=True, exist_ok=True)

    with patch("app.core.domain_intel.assert_safe_rdap_url", side_effect=lambda u, **_: u):
        with patch("app.core.domain_intel.httpx.AsyncClient.get", side_effect=httpx.ConnectTimeout("timeout")):
            with _make_client(unusable_db_path) as client:
                resp = client.post(
                    "/api/v1/domain-intel",
                    json={"domainOrUrl": "https://sbi-kyc-verify-now.xyz/login"},
                )
                assert resp.status_code == 200
                body = resp.json()
                assert body["lookalike"]["isLookalike"] is True
                assert body["rdap"]["status"] in {"timeout", "unavailable"}


def test_render_free_blueprint_has_no_persistent_disk_or_paid_service() -> None:
    render_yaml_path = REPO_ROOT / "render.yaml"
    raw = render_yaml_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)

    assert isinstance(parsed, dict)
    assert "databases" not in parsed
    assert "services" in parsed and isinstance(parsed["services"], list)
    assert len(parsed["services"]) == 1

    svc = parsed["services"][0]
    assert svc["type"] == "web"
    assert svc["name"] == "scam-kavach-api"
    assert svc["runtime"] == "docker"
    assert svc["plan"] == "free"
    assert svc["dockerfilePath"] == "./backend/Dockerfile"
    assert svc["dockerContext"] == "./backend"
    assert svc["healthCheckPath"] == "/api/v1/health"
    assert "disk" not in svc
    assert "disk" not in raw.lower().split("envvars")[0].replace("persistent disks", "")

    env_map = {item["key"]: item for item in svc["envVars"]}
    assert env_map["APP_ENV"]["value"] == "production"
    assert env_map["SQLITE_DB_PATH"]["value"] == "/app/data/scam_kavach_history.db"
    assert env_map["ML_ARTIFACTS_DIR"]["value"] == "/app/ml/artifacts"
    assert env_map["CORS_ORIGINS"]["sync"] is False
    assert "chrome-extension://" in env_map["CORS_ORIGIN_REGEX"]["value"]


def test_concurrent_database_initialization_from_multiple_threads(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_init" / "ephemeral.db"
    sample = run_analysis_pipeline(
        ScanRequest(input="Verify KYC urgently at http://sbi-kyc-lock.xyz", language="en")
    )

    barrier = threading.Barrier(12)

    def worker(idx: int) -> int:
        barrier.wait(timeout=5.0)
        store = HistoryStore(db_path)
        rec = sample.model_copy(update={"id": f"concurrent-{idx}"})
        store.save_scan(rec)
        return len(store.list_scans(limit=50))

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(worker, range(12)))

    assert all(count >= 1 for count in results)
    final_store = HistoryStore(db_path)
    assert final_store.count_scans() == 12

    # Verify WAL journal mode is enabled safely on the initialized SQLite database
    with sqlite3.connect(db_path) as conn:
        mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        assert mode == "wal"


def test_concurrent_api_health_analyze_and_history_calls(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_api.db"

    with _make_client(db_path) as client:
        barrier = threading.Barrier(12)

        def call_endpoints(idx: int) -> tuple[int, int, int]:
            barrier.wait(timeout=5.0)
            a_resp = client.post(
                "/api/v1/analyze",
                json={
                    "input": f"Dear SBI customer update PAN KYC #{idx} at http://sbi-kyc-{idx}.xyz",
                    "language": "en",
                    "saveToHistory": True,
                },
            )
            h_resp = client.get("/api/v1/health")
            hist_resp = client.get("/api/v1/history", params={"limit": 50})
            return a_resp.status_code, h_resp.status_code, hist_resp.status_code

        with ThreadPoolExecutor(max_workers=12) as pool:
            statuses = list(pool.map(call_endpoints, range(12)))

        assert all(s == (200, 200, 200) for s in statuses)
        final_hist = client.get("/api/v1/history", params={"limit": 50}).json()
        assert final_hist["total"] == 12


def test_corrupted_non_empty_db_is_not_overwritten_and_health_fails_fast(tmp_path: Path) -> None:
    corrupt_db = tmp_path / "corrupt_nonempty.db"
    corrupt_bytes = b"NOT-SQLITE-CORRUPT-HEADER-BYTES-1234567890"
    corrupt_db.write_bytes(corrupt_bytes)

    with _make_client(corrupt_db) as client:
        start = time.monotonic()
        health = client.get("/api/v1/health")
        elapsed = time.monotonic() - start

        assert elapsed < 2.0
        assert health.status_code == 200
        assert health.json()["sqliteReady"] is False
        assert health.json()["storedHistoryCount"] == 0

        assert client.get("/api/v1/history").status_code == 503
        assert (
            client.post(
                "/api/v1/analyze",
                json={"input": "https://sbi.co.in", "language": "en", "saveToHistory": True},
            ).status_code
            == 503
        )

    # Non-empty corrupted file MUST NOT be deleted or overwritten automatically
    assert corrupt_db.exists()
    assert corrupt_db.read_bytes() == corrupt_bytes

    # Health check also stays bounded (~1s) even when store write lock is held by another thread
    busy_db = tmp_path / "busy_lock.db"
    store = HistoryStore(busy_db)
    store._schema_initialized = False  # force check_health to acquire _lock

    def hold_lock() -> None:
        with store._lock:
            time.sleep(1.3)

    t = threading.Thread(target=hold_lock)
    t.start()
    try:
        time.sleep(0.05)
        start = time.monotonic()
        ready, count = store.check_health()
        elapsed = time.monotonic() - start
        assert ready is False
        assert count == 0
        assert elapsed < 2.5
    finally:
        t.join()

