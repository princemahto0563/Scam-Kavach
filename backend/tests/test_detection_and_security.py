from pathlib import Path
from fastapi.testclient import TestClient
import pytest
from app.config import Settings
from app.core.reputation import check_passive_reputation
from app.core.security import (
    assert_safe_reputation_endpoint,
    is_internal_hostname,
    is_restricted_ip,
    is_valid_public_domain_for_passive_lookup,
)
from app.main import create_app


def utf16_slice(text: str, start_idx: int, end_idx: int) -> str:
    """Replicate JavaScript String.prototype.slice(startIndex, endIndex) using UTF-16 code units."""
    encoded = text.encode("utf-16-le")
    return encoded[start_idx * 2 : end_idx * 2].decode("utf-16-le")


def assert_exact_utf16_offsets(text: str, annotations: list[dict]) -> None:
    prev_end = 0
    for idx, ann in enumerate(annotations, start=1):
        assert ann["indexNumber"] == idx
        assert ann["startIndex"] >= prev_end, "Annotations must not overlap"
        sliced = utf16_slice(text, ann["startIndex"], ann["endIndex"])
        assert sliced == ann["phrase"], f"UTF-16 slice mismatch: {sliced!r} != {ann['phrase']!r}"
        prev_end = ann["endIndex"]


SAMPLE_MESSAGES = [
    (
        "sbi-kyc",
        "fake_kyc",
        "Dear SBI Customer, your YONO account will be blocked in 2 hours due to expired PAN KYC. Update immediately at http://sbi-kyc-verify-now.xyz/yono/login and verify OTP to avoid suspension.",
    ),
    (
        "parcel-held",
        "courier_scam",
        "India Post Notice: Your parcel IN-482910 is held at customs due to incomplete address. Pay Rs. 25 redelivery fee within 24 hours at https://indiapost-parcel-fee.top/track?id=482910 or item will be returned.",
    ),
    (
        "job-offer",
        "job_offer",
        "Congratulations! You are shortlisted for Amazon/TCS part-time WFH job. Earn Rs. 4,500 daily for simple mobile ratings. Pay Rs. 999 refundable registration fee at http://hr-careers-onboarding.icu/apply-now to start today.",
    ),
    (
        "lottery",
        "lottery_scam",
        "MEGA JACKPOT ALERT! Your mobile number won Rs. 25,00,000 in KBC Lucky Draw 2026! Claim prize money before 6 PM by sending processing fee and Aadhaar at https://kbc-winner-claim2026.xyz/reward?code=WIN99",
    ),
    (
        "upi-refund",
        "upi_fraud",
        "Cashback Alert: Your failed electricity bill refund of Rs. 2,450 is approved. Approve the UPI collect request and enter your UPI PIN at https://npci-upi-cashback.top/refund-claim to receive money into your account.",
    ),
]


def make_client(tmp_path: Path) -> TestClient:
    settings = Settings(sqlite_db_path=str(tmp_path / "scam_kavach_test.db"))
    return TestClient(create_app(settings))


def test_all_five_sample_messages(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        for sample_id, expected_cat, text in SAMPLE_MESSAGES:
            resp = client.post(
                "/api/v1/analyze",
                json={"input": text, "language": "en", "sampleId": sample_id},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["verdict"] == "DANGEROUS"
            assert data["scamCategoryKey"] == expected_cat
            assert 58 <= data["riskScore"] <= 96
            assert data["scoreType"] == "heuristic_rule_score"
            assert data["mlStatus"]["status"] == "active"
            assert len(data["annotations"]) >= 4
            assert len(data["urlAnatomyList"]) == 1
            assert data["urlAnatomyList"][0]["reputationStatus"] == "unavailable"
            assert_exact_utf16_offsets(data["input"], data["annotations"])


def test_safe_official_urls_and_safe_hindi_messages(tmp_path: Path) -> None:
    safe_inputs = [
        "Check official bank updates directly at https://sbi.co.in or via your verified mobile app.",
        "https://cybercrime.gov.in",
        "https://sancharsaathi.gov.in",
        "https://indiapost.gov.in",
        "नमस्ते, कल सुबह 10 बजे कार्यालय में बैठक है। कृपया समय पर आएं।",
        "सुरक्षा सलाह: अपना OTP या बैंक पिन कभी किसी को न बताएं।",
    ]
    with make_client(tmp_path) as client:
        for text in safe_inputs:
            resp = client.post("/api/v1/analyze", json={"input": text, "language": "hi"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["verdict"] == "SAFE"
            assert data["riskScore"] == 0
            assert data["annotations"] == []
            assert "not a guarantee of safety" in data["summary"]["en"].lower()
            assert "गारंटी नहीं" in data["summary"]["hi"]


def test_suspicious_and_dangerous_url_vectors(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        # Mildly suspicious shortened URL
        short_resp = client.post(
            "/api/v1/analyze",
            json={"input": "Check link: https://bit.ly/3xYzDemo", "language": "en"},
        ).json()
        assert short_resp["verdict"] == "SUSPICIOUS"
        assert 18 <= short_resp["riskScore"] < 58

        # Typosquatted bank domain (hdfcbnk vs hdfcbank)
        typo_resp = client.post(
            "/api/v1/analyze",
            json={"input": "Verify alert at https://hdfcbnk-security.com/login", "language": "en"},
        ).json()
        assert typo_resp["verdict"] == "DANGEROUS"
        assert typo_resp["urlAnatomyList"][0]["legitimateDomain"] == "hdfcbank.com"

        # Punycode domain
        puny_resp = client.post(
            "/api/v1/analyze",
            json={"input": "Verify at http://xn--pple-43d.com/auth", "language": "en"},
        ).json()
        assert puny_resp["urlAnatomyList"][0]["isPunycode"] is True
        assert puny_resp["verdict"] != "SAFE"

        # APK download courier scam
        apk_resp = client.post(
            "/api/v1/analyze",
            json={"input": "Install courier app http://courier-parcel.top/track.apk", "language": "en"},
        ).json()
        assert apk_resp["verdict"] == "DANGEROUS"
        assert apk_resp["urlAnatomyList"][0]["hasApkExtension"] is True


def test_hindi_and_hinglish_scam_detection(tmp_path: Path) -> None:
    cases = [
        (
            "Aapka SBI account band ho jayega, turant kyc update karo aur otp share karo http://sbi-kyc-check.xyz",
            "fake_kyc",
            "DANGEROUS",
        ),
        (
            "प्रिय ग्राहक, आपका खाता 2 घंटे में बंद हो जाएगा। तुरंत अपडेट करें http://sbi-kyc-portal.xyz पर और OTP साझा करें।",
            "fake_kyc",
            "DANGEROUS",
        ),
        (
            "कैशबैक सूचना: रिफंड पाने के लिए पिन डालें और कलेक्ट रिक्वेस्ट स्वीकार करें https://npci-cashback.top/refund",
            "upi_fraud",
            "DANGEROUS",
        ),
        (
            "TRAI सूचना: आपका सिम 2 घंटे में बंद कर दिया जाएगा। डिजिटल अरेस्ट से बचने के लिए 9 दबाएं।",
            "trai_scam",
            "DANGEROUS",
        ),
        (
            "बधाई हो! आपकी लॉटरी जीती है ₹25,00,000, इनाम की राशि पाने के लिए प्रोसेसिंग फीस जमा करें।",
            "lottery_scam",
            "DANGEROUS",
        ),
    ]
    with make_client(tmp_path) as client:
        for text, expected_cat, expected_verdict in cases:
            resp = client.post("/api/v1/analyze", json={"input": text, "language": "hi"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["verdict"] == expected_verdict
            assert data["scamCategoryKey"] == expected_cat
            assert_exact_utf16_offsets(data["input"], data["annotations"])


def test_utf16_emoji_and_multiple_repeated_urls(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        emoji_english = (
            "🚨🚨 Dear SBI Customer ⚠️ your account will be blocked in 2 hours "
            "💰 at http://sbi-kyc.xyz/login and verify OTP"
        )
        res1 = client.post("/api/v1/analyze", json={"input": emoji_english, "language": "en"}).json()
        assert res1["verdict"] == "DANGEROUS"
        assert len(res1["annotations"]) >= 4
        assert_exact_utf16_offsets(res1["input"], res1["annotations"])

        emoji_hindi = "🚨 आपातकालीन: आपका खाता 2 घंटे में बंद हो जाएगा 🚨 कृपया तुरंत OTP साझा करें 💰"
        res2 = client.post("/api/v1/analyze", json={"input": emoji_hindi, "language": "hi"}).json()
        assert res2["verdict"] == "DANGEROUS"
        assert len(res2["annotations"]) >= 2
        assert_exact_utf16_offsets(res2["input"], res2["annotations"])

        repeated_urls = "Compare https://sbi.co.in with http://sbi-login.xyz/auth and http://sbi-login.xyz/auth"
        res3 = client.post("/api/v1/analyze", json={"input": repeated_urls, "language": "en"}).json()
        assert len(res3["urlAnatomyList"]) == 2
        assert len(res3["annotations"]) == 2
        assert_exact_utf16_offsets(res3["input"], res3["annotations"])


def test_malformed_urls_and_ssrf_security_guards(tmp_path: Path) -> None:
    assert is_restricted_ip("127.0.0.1") is True
    assert is_restricted_ip("169.254.169.254") is True
    assert is_restricted_ip("10.0.0.5") is True
    assert is_internal_hostname("localhost") is True
    assert is_internal_hostname("metadata.google.internal") is True
    assert is_valid_public_domain_for_passive_lookup("127.0.0.1") is False
    assert is_valid_public_domain_for_passive_lookup("sbi.co.in") is True
    assert check_passive_reputation("sbi.co.in") == "unavailable"

    with pytest.raises(ValueError):
        assert_safe_reputation_endpoint("http://rdap.org/domain/example.com")
    with pytest.raises(ValueError):
        assert_safe_reputation_endpoint("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(ValueError):
        assert_safe_reputation_endpoint("https://evil.example.com/steal")
    assert assert_safe_reputation_endpoint("https://rdap.org/domain/example.com").startswith("https://")

    with make_client(tmp_path) as client:
        malformed = client.post("/api/v1/analyze", json={"input": "http://", "language": "en"}).json()
        assert malformed["verdict"] == "SUSPICIOUS"
        assert malformed["urlAnatomyList"][0]["reputationStatus"] == "unavailable"

        ssrf_url = client.post(
            "/api/v1/analyze",
            json={"input": "Verify at http://169.254.169.254/latest/meta-data", "language": "en"},
        ).json()
        assert ssrf_url["verdict"] == "DANGEROUS"
        assert ssrf_url["urlAnatomyList"][0]["isIpHost"] is True
        assert_exact_utf16_offsets(ssrf_url["input"], ssrf_url["annotations"])


def test_api_validation_and_sqlite_history_filtering_and_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "persisted.db"
    settings = Settings(sqlite_db_path=str(db_file))

    with TestClient(create_app(settings)) as client1:
        # Reject extra forbidden keys, control-only short strings, >2000 chars
        assert client1.post("/api/v1/analyze", json={"input": "abc", "language": "en"}).status_code == 422
        assert client1.post("/api/v1/analyze", json={"input": "x" * 2001, "language": "en"}).status_code == 422
        assert client1.post("/api/v1/analyze", json={"input": "valid text", "language": "fr"}).status_code == 422
        assert client1.post(
            "/api/v1/analyze", json={"input": "valid text", "language": "en", "extraField": 1}
        ).status_code == 422

        # Save one DANGEROUS and one SAFE scan
        client1.post("/api/v1/analyze", json={"input": SAMPLE_MESSAGES[0][2], "language": "en"})
        client1.post("/api/v1/analyze", json={"input": "Official portal https://sbi.co.in", "language": "en"})

    # Re-open app pointing to same SQLite file to verify persistence
    with TestClient(create_app(settings)) as client2:
        all_hist = client2.get("/api/v1/history").json()
        assert all_hist["total"] == 2

        danger_hist = client2.get("/api/v1/history?verdict=DANGEROUS").json()
        assert danger_hist["total"] == 1
        assert danger_hist["items"][0]["verdict"] == "DANGEROUS"

        safe_hist = client2.get("/api/v1/history?verdict=SAFE").json()
        assert safe_hist["total"] == 1
        assert safe_hist["items"][0]["verdict"] == "SAFE"

        cleared = client2.delete("/api/v1/history").json()
        assert cleared["deleted"] == 2
        assert client2.get("/api/v1/history").json()["total"] == 0


def test_zero_outbound_fetch_in_backend_source() -> None:
    app_dir = Path(__file__).resolve().parent.parent / "app"
    forbidden = ("requests.get", "requests.post", "httpx.get", "httpx.post", "urlopen(")
    for py_file in app_dir.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in content, f"Forbidden outbound HTTP call '{token}' found in {py_file}"
