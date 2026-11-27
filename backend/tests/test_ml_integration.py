import json
import shutil
from pathlib import Path
from fastapi.testclient import TestClient
from app.config import Settings
from app.main import create_app


REAL_ARTIFACTS = Path(__file__).resolve().parent.parent / "ml" / "artifacts"


def make_client(tmp_path: Path, artifacts_dir: Path | None = None) -> TestClient:
    settings = Settings(
        sqlite_db_path=str(tmp_path / "ml_test.db"),
        ml_artifacts_dir=str(artifacts_dir or REAL_ARTIFACTS),
    )
    return TestClient(create_app(settings))


def test_health_reports_active_ml_models(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["ruleEngine"] == "active"
        assert body["mlStatus"] == "active"
        assert body["zeroFetchPolicy"] == "enforced"


def test_url_only_input_uses_url_model_only(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={"input": "http://sbi-kyc-verify-now.xyz/yono/login", "language": "en"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["inputType"] == "url"
        assert data["verdict"] == "DANGEROUS"
        assert data["mlStatus"]["status"] == "active"
        assert data["mlStatus"]["urlModel"]["status"] == "active"
        assert data["mlStatus"]["urlModel"]["rawScore"] is not None
        assert len(data["mlStatus"]["urlModel"]["topIndicators"]) > 0
        assert data["mlStatus"]["messageModel"]["status"] == "not_applicable"
        assert data["mlStatus"]["inferenceLatencyMs"] >= 0


def test_message_only_input_uses_message_model_only(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "Congratulations! You won a cash prize of Rs. 25,000. Call immediately to claim prize money.",
                "language": "en",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["inputType"] == "message"
        assert data["mlStatus"]["status"] == "active"
        assert data["mlStatus"]["urlModel"]["status"] == "not_applicable"
        assert data["mlStatus"]["messageModel"]["status"] == "active"
        assert data["mlStatus"]["messageModel"]["rawScore"] is not None


def test_mixed_input_runs_both_models_independently(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "Dear SBI Customer, your YONO account will be blocked in 2 hours. Update at http://sbi-kyc-verify-now.xyz/yono/login",
                "language": "en",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["inputType"] == "mixed"
        assert data["verdict"] == "DANGEROUS"
        assert data["riskScore"] >= 58
        assert data["mlStatus"]["urlModel"]["status"] == "active"
        assert data["mlStatus"]["messageModel"]["status"] == "active"


def test_safe_official_domains_and_benign_banking_messages(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        for url in ("https://sbi.co.in", "https://cybercrime.gov.in", "https://indiapost.gov.in"):
            data = client.post("/api/v1/analyze", json={"input": url, "language": "en"}).json()
            assert data["verdict"] == "SAFE"
            assert data["riskScore"] == 0
            assert data["mlStatus"]["urlModel"]["status"] == "active"

        benign_banking_texts = [
            "Your OTP for SBI netbanking login is 482910. Never share OTP with anyone.",
            "Please visit your nearest bank branch during working hours to update KYC documents.",
            "Payment of Rs. 500 received in your bank account via UPI.",
        ]
        for msg in benign_banking_texts:
            data = client.post("/api/v1/analyze", json={"input": msg, "language": "en"}).json()
            # Deterministic rule engine must NOT silently get overridden by noisy UCI SMS probabilities
            assert data["verdict"] == "SAFE", f"Benign banking text falsely triggered rules: {msg}"
            assert data["riskScore"] == 0


def test_hindi_and_hinglish_ml_honesty(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        # Pure Devanagari scam -> deterministic rules flag DANGEROUS, ML reports unsupported_script honestly
        dev_scam = "प्रिय ग्राहक, आपका खाता 2 घंटे में बंद हो जाएगा। कृपया OTP साझा करें।"
        res1 = client.post("/api/v1/analyze", json={"input": dev_scam, "language": "hi"}).json()
        assert res1["verdict"] == "DANGEROUS"
        assert res1["mlStatus"]["messageModel"]["status"] == "unsupported_script"
        assert res1["mlStatus"]["messageModel"]["rawScore"] is None

        # Pure Devanagari safe -> deterministic SAFE, ML unsupported_script
        dev_safe = "सुरक्षा सलाह: अपना OTP या बैंक पिन कभी किसी को न बताएं।"
        res2 = client.post("/api/v1/analyze", json={"input": dev_safe, "language": "hi"}).json()
        assert res2["verdict"] == "SAFE"
        assert res2["mlStatus"]["messageModel"]["status"] == "unsupported_script"

        # Hinglish scam with URL -> runs both models + deterministic rules
        hinglish = "Aapka SBI account band ho jayega, turant kyc update karo aur otp share karo http://sbi-kyc-check.xyz"
        res3 = client.post("/api/v1/analyze", json={"input": hinglish, "language": "hi"}).json()
        assert res3["verdict"] == "DANGEROUS"
        assert res3["mlStatus"]["urlModel"]["status"] == "active"
        assert res3["mlStatus"]["messageModel"]["status"] == "active"


def test_missing_or_corrupted_model_artifacts_fail_safely(tmp_path: Path) -> None:
    # 1. Missing artifacts directory
    empty_dir = tmp_path / "missing_artifacts"
    with make_client(tmp_path, artifacts_dir=empty_dir) as client_missing:
        health = client_missing.get("/api/v1/health").json()
        assert health["mlStatus"] == "unavailable"
        assert health["ruleEngine"] == "active"

        res = client_missing.post(
            "/api/v1/analyze",
            json={
                "input": "Dear SBI Customer, verify OTP at http://sbi-kyc-verify-now.xyz/yono/login",
                "language": "en",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["verdict"] == "DANGEROUS"
        assert body["mlStatus"]["status"] == "unavailable"

    # 2. Corrupted / tampered .joblib artifact (SHA-256 mismatch)
    tampered_dir = tmp_path / "tampered_artifacts"
    shutil.copytree(REAL_ARTIFACTS, tampered_dir)
    (tampered_dir / "url_pipeline.joblib").write_bytes(b"corrupted-untrusted-pickle-payload")
    # Also tamper message metrics JSON
    msg_meta = json.loads((tampered_dir / "message_metrics.json").read_text(encoding="utf-8"))
    msg_meta["artifact"]["sha256"] = "0" * 64
    (tampered_dir / "message_metrics.json").write_text(json.dumps(msg_meta), encoding="utf-8")

    with make_client(tmp_path, artifacts_dir=tampered_dir) as client_tampered:
        health = client_tampered.get("/api/v1/health").json()
        assert health["mlStatus"] == "unavailable"
        res = client_tampered.post(
            "/api/v1/analyze",
            json={"input": "Verify at http://sbi-kyc-verify-now.xyz/yono/login", "language": "en"},
        )
        assert res.status_code == 200
        assert res.json()["verdict"] == "DANGEROUS"
        assert res.json()["mlStatus"]["status"] == "unavailable"
