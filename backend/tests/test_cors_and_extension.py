from pathlib import Path
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_prod_client(tmp_path: Path, cors_origins: str = "https://scamkavach.example.com") -> TestClient:
    settings = Settings(
        app_env="production",
        sqlite_db_path=str(tmp_path / "ext_cors_test.db"),
        cors_origins=cors_origins,
    )
    app = create_app(settings)
    return TestClient(app)


def test_cors_allows_configured_https_origin_and_chrome_extension_origin(tmp_path: Path) -> None:
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    web_origin = "https://scamkavach.example.com"

    with _make_prod_client(tmp_path, cors_origins=web_origin) as client:
        # Preflight from Chrome extension (32 [a-p] chars ID)
        preflight_ext = client.options(
            "/api/v1/analyze",
            headers={
                "Origin": ext_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert preflight_ext.status_code == 200
        assert preflight_ext.headers.get("access-control-allow-origin") == ext_origin

        # Preflight from configured production HTTPS PWA origin
        preflight_web = client.options(
            "/api/v1/analyze",
            headers={
                "Origin": web_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert preflight_web.status_code == 200
        assert preflight_web.headers.get("access-control-allow-origin") == web_origin

        # Untrusted third-party web origin must NOT receive allow-origin
        preflight_evil = client.options(
            "/api/v1/analyze",
            headers={
                "Origin": "https://untrusted-site.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert preflight_evil.headers.get("access-control-allow-origin") is None


def test_extension_style_analyze_without_saving_history(tmp_path: Path) -> None:
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"

    with _make_prod_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            headers={"Origin": ext_origin},
            json={
                "input": "http://sbi-kyc-update-alert.top/verify-pan",
                "language": "en",
                "saveToHistory": False,
            },
        )
        assert resp.status_code == 200
        assert resp.headers.get("access-control-allow-origin") == ext_origin
        body = resp.json()
        assert body["verdict"] in ("SUSPICIOUS", "DANGEROUS")
        assert body["riskScore"] > 0

        # Active browser tab URLs inspected from extension popup with saveToHistory=False
        # must not persist silently to scan history.
        hist = client.get("/api/v1/history")
        assert hist.status_code == 200
        assert hist.json()["total"] == 0


def test_production_mode_disables_docs_and_sets_no_store_headers(tmp_path: Path) -> None:
    with _make_prod_client(tmp_path) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert "no-store" in health.headers.get("cache-control", "")
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert health.headers.get("referrer-policy") == "no-referrer"

        docs = client.get("/docs")
        assert docs.status_code == 404
        openapi = client.get("/openapi.json")
        assert openapi.status_code == 404
