from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import pytest

from app.api import feature_phone_routes
from app.config import Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    feature_phone_routes.feature_phone_rate_limiter._hits.clear()
    app = create_app(Settings(sqlite_db_path=str(tmp_path / "feature_phone_test.db")))
    with TestClient(app) as tc:
        yield tc


@pytest.mark.parametrize(
    ("sms_text", "lang", "expected_cat", "min_verdicts"),
    [
        (
            "Dear SBI Customer, your YONO account will be blocked in 2 hours due to expired PAN KYC. Update at http://sbi-kyc-verify-now.xyz",
            "en",
            "fake_kyc",
            {"DANGEROUS"},
        ),
        (
            "आपका SBI खाता 2 घंटे में बंद हो जाएगा क्योंकि PAN KYC अधूरी है। अभी अपडेट करें http://sbi-kyc-verify-now.xyz",
            "hi",
            "fake_kyc",
            {"DANGEROUS", "SUSPICIOUS"},
        ),
        (
            "CONGRATULATIONS! KBC Lucky Draw winner of Rs. 25,00,000. WhatsApp only 9714275760 to pay file charge.",
            "en",
            "lottery_scam",
            {"DANGEROUS"},
        ),
        (
            "बधाई हो केबीसी लॉटरी में आप जीते हैं 25 लाख रुपये! केवल व्हाट्सऐप नंबर 9714275760 पर फाइल चार्ज भेजें।",
            "hi",
            "lottery_scam",
            {"DANGEROUS", "SUSPICIOUS"},
        ),
        (
            "Cashback alert! Approve UPI collect request and enter UPI PIN to receive money or share OTP 482910.",
            "en",
            "upi_fraud",
            {"DANGEROUS"},
        ),
        (
            "Dear consumer your electricity power will be disconnected tonight at 9:30 PM because bill was not updated. Call electricity officer 9876543210.",
            "en",
            "utility_scam",
            {"DANGEROUS", "SUSPICIOUS"},
        ),
    ],
)
def test_feature_phone_sms_analysis_en_hi_and_160_char_limit(
    client: TestClient,
    sms_text: str,
    lang: str,
    expected_cat: str,
    min_verdicts: set[str],
) -> None:
    before_count = client.get("/api/v1/health").json()["storedHistoryCount"]

    res = client.post(
        "/api/v1/feature-phone/analyze-sms",
        json={"message": sms_text, "language": lang},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["isPrototypeSimulation"] is True
    assert body["smsSent"] is False
    assert body["language"] == lang
    assert body["verdict"] in min_verdicts
    assert body["scamCategoryKey"] == expected_cat
    assert 1 <= len(body["smsReplyText"]) <= 160
    assert body["smsCharCount"] == len(body["smsReplyText"])
    assert len(body["reason"][lang]) > 5
    assert len(body["recommendedAction"][lang]) > 5

    # Ensure raw phone numbers from SMS are masked in both entity list and scanResult preview
    if "9714275760" in sms_text:
        assert "9714275760" not in " ".join(body["maskedPhonesDetected"])
        assert any(p.endswith("5760") for p in body["maskedPhonesDetected"])
        assert "9714275760" not in body["scanResult"]["input"]

    # Raw SMS check must NEVER persist into SQLite history
    after_count = client.get("/api/v1/health").json()["storedHistoryCount"]
    assert after_count == before_count


def test_feature_phone_sms_validation_safe_input_and_failure_never_returns_safe(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Too short / whitespace-only rejected
    assert client.post("/api/v1/feature-phone/analyze-sms", json={"message": "ok", "language": "en"}).status_code == 422
    assert client.post("/api/v1/feature-phone/analyze-sms", json={"message": "   ", "language": "en"}).status_code == 422

    # 2. Oversized (> 600 chars) rejected
    assert client.post("/api/v1/feature-phone/analyze-sms", json={"message": "A" * 601, "language": "en"}).status_code == 422

    # 3. Benign message stays honest SAFE without exceeding 160 chars & never logs raw SMS/phone
    secret_phone = "9811122233"
    with caplog.at_level(logging.INFO):
        ok_res = client.post(
            "/api/v1/feature-phone/analyze-sms",
            json={"message": f"Reach home safely by 8 PM, call Rahul on {secret_phone}.", "language": "en"},
        )
    assert ok_res.status_code == 200
    ok_body = ok_res.json()
    assert ok_body["verdict"] == "SAFE"
    assert len(ok_body["smsReplyText"]) <= 160
    assert secret_phone not in ok_body["scanResult"]["input"]
    assert secret_phone not in caplog.text

    # 4. Internal analysis failure MUST fail loudly (500) and NEVER emit a Safe verdict
    with patch(
        "app.core.feature_phone.run_analysis_pipeline",
        side_effect=RuntimeError("simulated pipeline error"),
    ):
        fail_res = client.post(
            "/api/v1/feature-phone/analyze-sms",
            json={"message": "Verify OTP urgently or account blocked", "language": "en"},
        )
    assert fail_res.status_code == 500
    assert "safe" in fail_res.json()["detail"].lower()
    assert fail_res.json().get("verdict") is None


def test_ivr_menu_options_and_bilingual_scripts(client: TestClient) -> None:
    for lang in ("en", "hi"):
        menu_res = client.get(f"/api/v1/feature-phone/ivr/menu?language={lang}")
        assert menu_res.status_code == 200
        menu = menu_res.json()
        assert menu["isPrototypeSimulation"] is True
        assert menu["voiceCallsActive"] is False
        assert menu["language"] == lang
        assert [o["digit"] for o in menu["options"]] == [1, 2, 3, 4, 5]

        for digit in (1, 2, 3, 4, 5):
            opt_res = client.get(f"/api/v1/feature-phone/ivr/option/{digit}?language={lang}")
            assert opt_res.status_code == 200
            detail = opt_res.json()
            assert detail["isPrototypeSimulation"] is True
            assert detail["voiceCallsActive"] is False
            assert detail["digit"] == digit
            assert len(detail["script"][lang]) >= 60
            assert len(detail["keyTakeaway"][lang]) >= 15
            assert "1930" in detail["helplineNote"][lang]

    # Verify factual accuracy guarantees on revised IVR scripts
    opt1 = client.get("/api/v1/feature-phone/ivr/option/1?language=en").json()
    assert "banks never send sms links" not in opt1["script"]["en"].lower()
    assert "official banking app" in opt1["script"]["en"].lower()

    opt2 = client.get("/api/v1/feature-phone/ivr/option/2?language=en").json()
    assert "you cannot win" not in opt2["script"]["en"].lower()

    opt3 = client.get("/api/v1/feature-phone/ivr/option/3?language=en").json()
    opt3_lower = opt3["script"]["en"].lower()
    assert "never disclose otp" in opt3_lower
    assert "only required when money goes out" not in opt3_lower
    assert "authorizes outgoing payments" in opt3_lower
    assert "not enter a upi pin to receive money" in opt3_lower
    assert "केवल खाते से पैसे कटने पर लगता है" not in opt3["script"]["hi"]

    opt4 = client.get("/api/v1/feature-phone/ivr/option/4?language=en").json()
    assert "कभी निजी नंबर पर कॉल करने" not in opt4["script"]["hi"] or "कभी नहीं कहता" not in opt4["script"]["hi"]

    # Invalid digit rejected cleanly
    assert client.get("/api/v1/feature-phone/ivr/option/9?language=en").status_code == 404
    assert client.get("/api/v1/feature-phone/ivr/option/0?language=hi").status_code == 404


def test_no_telecom_or_sms_sdk_imports_in_feature_phone_modules() -> None:
    backend_app = Path(__file__).resolve().parent.parent / "app"
    for mod in (backend_app / "core" / "feature_phone.py", backend_app / "api" / "feature_phone_routes.py"):
        src = mod.read_text(encoding="utf-8").lower()
        for forbidden in ("twilio", "nexmo", "vonage", "boto3", "subprocess", "smtplib"):
            assert forbidden not in src
