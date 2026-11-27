from __future__ import annotations

import io
import logging
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont
import pytest
from fastapi.testclient import TestClient
import zxingcpp

from app.api import routes as api_routes
from app.config import Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    api_routes.ocr_rate_limiter._hits.clear()
    app = create_app(Settings(sqlite_db_path=str(tmp_path / "phase4c_bench.db")))
    with TestClient(app) as tc:
        yield tc


FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "phase4c"
KBC_LOTTERY_FIXTURE = FIXTURE_DIR / "kbc_lottery_poster.jpg"
KBC_CROREPATI_FIXTURE = FIXTURE_DIR / "kbc_crorepati_poster.jpg"
FAKE_IPHONE_QR_FIXTURE = FIXTURE_DIR / "fake_iphone_qr_screenshot.jpg"


def _load_font(size: int, prefer_devanagari: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/System/Library/Fonts/Kohinoor.ttc",
            "/System/Library/Fonts/Supplemental/Devanagari Sangam MN.ttc",
            "/Library/Fonts/Arial Unicode.ttf",
        ]
        if prefer_devanagari
        else [
            "/System/Library/Fonts/Helvetica.ttc",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Kohinoor.ttc",
        ]
    )
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _make_qr_pil(payload: str, scale: int = 5) -> Image.Image:
    bc = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    zimg = zxingcpp.write_barcode_to_image(bc, scale=scale)
    return Image.fromarray(np.asarray(zimg)).convert("RGB")


# ---------------------------------------------------------------------------
# 1. Real Hackathon Fixture Tests (explicitly skipped when files are absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not KBC_LOTTERY_FIXTURE.exists(),
    reason="Real fixture kbc_lottery_poster.jpg is not present in backend/tests/fixtures/phase4c/",
)
def test_real_fixture_kbc_lottery_poster(client: TestClient) -> None:
    raw = KBC_LOTTERY_FIXTURE.read_bytes()
    resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("kbc_lottery_poster.jpg", raw, "image/jpeg")},
        data={"language": "en", "ocrLangs": "eng+hin"},
    )
    assert resp.status_code == 200
    ocr = resp.json()
    text_lower = ocr["extractedText"].lower()
    assert len(text_lower.strip()) >= 40
    assert "5760" in " ".join(ocr["detectedPhonesMasked"])
    assert "9714275760" not in " ".join(ocr["detectedPhonesMasked"])
    assert ocr["hindiTextDetected"] is True
    assert ocr["qrPayloads"] == []
    assert ocr["qrDecodeStatus"] == "not_detected"
    assert any(tok in text_lower for tok in ("kbc", "crorepati", "crorpati"))
    assert "whatsapp" in text_lower
    assert "state bank" in text_lower

    analyzed = client.post(
        "/api/v1/analyze",
        json={"input": ocr["extractedText"], "language": "en", "saveToHistory": False},
    )
    assert analyzed.status_code == 200
    body = analyzed.json()
    assert body["verdict"] == "DANGEROUS"
    assert body["riskScore"] >= 58
    assert body["scamCategoryKey"] == "lottery_scam"
    rule_ids = {r["id"] for r in body["ruleHits"]}
    assert {"reward-lottery-lure", "impersonation-cues", "whatsapp-contact-trap"} <= rule_ids


@pytest.mark.skipif(
    not KBC_CROREPATI_FIXTURE.exists(),
    reason="Real fixture kbc_crorepati_poster.jpg is not present in backend/tests/fixtures/phase4c/",
)
def test_real_fixture_kbc_crorepati_poster(client: TestClient) -> None:
    raw = KBC_CROREPATI_FIXTURE.read_bytes()
    resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("kbc_crorepati_poster.jpg", raw, "image/jpeg")},
        data={"language": "hi", "ocrLangs": "eng+hin"},
    )
    assert resp.status_code == 200
    ocr = resp.json()
    text_lower = ocr["extractedText"].lower()
    assert len(text_lower.strip()) >= 40
    assert ocr["qrPayloads"] == []
    assert ocr["qrDecodeStatus"] == "not_detected"
    assert "kbc" in text_lower
    assert "state bank" in text_lower
    assert "25,00,000" in text_lower or "2500000" in text_lower

    analyzed = client.post(
        "/api/v1/analyze",
        json={"input": ocr["extractedText"], "language": "hi", "saveToHistory": False},
    )
    assert analyzed.status_code == 200
    body = analyzed.json()
    assert body["verdict"] == "DANGEROUS"
    assert body["riskScore"] >= 58
    assert body["scamCategoryKey"] == "lottery_scam"


@pytest.mark.skipif(
    not FAKE_IPHONE_QR_FIXTURE.exists(),
    reason="Real fixture fake_iphone_qr_screenshot.jpg is not present in backend/tests/fixtures/phase4c/",
)
def test_real_fixture_fake_iphone_qr_screenshot(client: TestClient) -> None:
    raw = FAKE_IPHONE_QR_FIXTURE.read_bytes()
    resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("fake_iphone_qr.jpg", raw, "image/jpeg")},
        data={"language": "en", "ocrLangs": "eng+hin"},
    )
    assert resp.status_code == 200
    ocr = resp.json()
    assert ocr["qrDecodeStatus"] == "decoded"
    assert len(ocr["qrPayloads"]) == 1
    qr_url = ocr["qrPayloads"][0]["rawContent"]
    assert qr_url.startswith("https://s.turboffer.net/win")
    assert qr_url in ocr["detectedUrls"]
    assert ocr["hindiTextDetected"] is False

    analyzed_text = client.post(
        "/api/v1/analyze",
        json={"input": ocr["extractedText"], "language": "en", "saveToHistory": False},
    )
    assert analyzed_text.status_code == 200
    body_text = analyzed_text.json()
    assert body_text["verdict"] == "DANGEROUS"
    assert body_text["scamCategoryKey"] == "lottery_scam"

    analyzed_qr = client.post(
        "/api/v1/analyze",
        json={"input": qr_url, "language": "en", "saveToHistory": False},
    )
    assert analyzed_qr.status_code == 200
    body_qr = analyzed_qr.json()
    assert body_qr["verdict"] in {"SUSPICIOUS", "DANGEROUS"}
    assert body_qr["riskScore"] >= 18
    assert "url-lure-tracking" in {r["id"] for r in body_qr["ruleHits"]}


# ---------------------------------------------------------------------------
# 2. Synthetic Colored Poster, Bilingual, QR Crop, Unreadable QR & Calibration
# ---------------------------------------------------------------------------


def test_colored_kbc_sbi_poster_ocr_masking_and_classification(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    img = Image.new("RGB", (920, 620), color="#0B1F4D")
    draw = ImageDraw.Draw(img)
    # Red promotional top banner with yellow/white text (stress-tests poster preprocessing)
    draw.rectangle([0, 0, 920, 115], fill="#B91C1C")
    f_title = _load_font(40)
    f_body = _load_font(28)

    draw.text((40, 26), "KBC KAUN BANEGA CROREPATI WINNER", fill="#FACC15", font=f_title)
    draw.text((40, 150), "CONGRATULATIONS! State Bank of India", fill="#FFFFFF", font=f_body)
    draw.text((40, 210), "Lottery Prize Amount: Rs. 25,00,000", fill="#FDE047", font=f_body)
    draw.text((40, 270), "All India SIM Card Lucky Draw No: 1166", fill="#FFFFFF", font=f_body)
    draw.rectangle([30, 345, 890, 560], fill="#FFFFFF")
    draw.text((55, 375), "Contact Lottery Manager on WhatsApp only", fill="#111827", font=f_body)
    draw.text((55, 435), "WhatsApp Call Only: 9714275760", fill="#991B1B", font=f_title)
    draw.text((55, 495), "Do not share details with anyone else", fill="#1E293B", font=f_body)

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=88)

    with caplog.at_level(logging.INFO):
        ocr_resp = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("kbc_synth_poster.jpg", buf.getvalue(), "image/jpeg")},
            data={"language": "en", "ocrLangs": "eng+hin"},
        )
    assert ocr_resp.status_code == 200
    ocr = ocr_resp.json()
    extracted = ocr["extractedText"]
    lower = extracted.lower()
    assert "9714275760" not in " ".join(ocr["detectedPhonesMasked"])
    assert any(p.endswith("5760") for p in ocr["detectedPhonesMasked"])
    assert any(k in lower for k in ("kbc", "crorepati", "lottery", "25"))
    assert ocr["qrDecodeStatus"] == "not_detected"
    assert "9714275760" not in caplog.text

    analyze_resp = client.post(
        "/api/v1/analyze",
        json={"input": extracted, "language": "en", "saveToHistory": False},
    )
    assert analyze_resp.status_code == 200
    analysis = analyze_resp.json()
    assert analysis["verdict"] == "DANGEROUS"
    assert analysis["riskScore"] >= 58
    # Crucial bug fix: SBI mention on a KBC poster must classify as lottery_scam, not fake_kyc
    assert analysis["scamCategoryKey"] == "lottery_scam"
    rule_ids = {r["id"] for r in analysis["ruleHits"]}
    assert "reward-lottery-lure" in rule_ids
    assert "whatsapp-contact-trap" in rule_ids


def test_bilingual_hindi_english_kbc_poster_detection(client: TestClient) -> None:
    img = Image.new("RGB", (980, 560), color="#FAF7F2")
    draw = ImageDraw.Draw(img)
    f_hi = _load_font(34, prefer_devanagari=True)
    f_en = _load_font(30, prefer_devanagari=False)

    draw.rectangle([0, 0, 980, 95], fill="#14213D")
    draw.text((40, 24), "कौन बनेगा करोड़पति लॉटरी विजेता 2026", fill="#FACC15", font=f_hi)
    draw.text((40, 130), "25 लाख रुपये का इनाम - स्टेट बैंक ऑफ इंडिया", fill="#111827", font=f_hi)
    draw.text((40, 200), "केवल व्हाट्सऐप नंबर पर संपर्क करें: 9714275760", fill="#B91C1C", font=f_hi)
    draw.text((40, 285), "KBC Lottery Manager WhatsApp Call Only", fill="#1E293B", font=f_en)
    draw.text((40, 345), "Lottery No: 1166   Prize: Rs. 25,00,000", fill="#14213D", font=f_en)

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)

    ocr_resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("kbc_hi_en.jpg", buf.getvalue(), "image/jpeg")},
        data={"language": "hi", "ocrLangs": "eng+hin"},
    )
    assert ocr_resp.status_code == 200
    ocr = ocr_resp.json()
    assert ocr["hindiTextDetected"] is True
    assert any(p.endswith("5760") for p in ocr["detectedPhonesMasked"])

    analyze_resp = client.post(
        "/api/v1/analyze",
        json={"input": ocr["extractedText"], "language": "hi", "saveToHistory": False},
    )
    assert analyze_resp.status_code == 200
    analysis = analyze_resp.json()
    assert analysis["verdict"] == "DANGEROUS"
    assert analysis["scamCategoryKey"] == "lottery_scam"


def test_fake_iphone_qr_cropped_region_decode_and_prize_analysis(client: TestClient) -> None:
    # Simulate a tall mobile giveaway popup with a small embedded QR in bottom-right
    canvas = Image.new("RGB", (680, 1080), color="#111827")
    draw = ImageDraw.Draw(canvas)
    f_big = _load_font(42)
    f_med = _load_font(28)

    draw.rectangle([30, 40, 650, 480], fill="#1F2937")
    draw.text((60, 80), "CONGRATULATIONS!", fill="#FACC15", font=f_big)
    draw.text((60, 155), "You could be the winner of", fill="#FFFFFF", font=f_med)
    draw.text((60, 210), "Win iPhone 14 Pro Free Gift", fill="#38BDF8", font=f_big)
    draw.text((60, 310), "Scan this QR code to claim prize", fill="#FDE047", font=f_med)

    qr_img = _make_qr_pil("https://iphone14-winner-claim-now.xyz/claim", scale=4)
    # Place white padded QR card cleanly in bottom-right subregion
    draw.rectangle([365, 585, 625, 845], fill="#FFFFFF")
    qr_resized = qr_img.resize((220, 220), Image.Resampling.NEAREST)
    canvas.paste(qr_resized, (385, 605))

    buf = io.BytesIO()
    canvas.save(buf, format="JPEG", quality=88)

    ocr_resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("fake_iphone_qr.jpg", buf.getvalue(), "image/jpeg")},
        data={"language": "en", "ocrLangs": "eng+hin"},
    )
    assert ocr_resp.status_code == 200
    ocr = ocr_resp.json()
    assert ocr["qrDecodeStatus"] == "decoded"
    assert len(ocr["qrPayloads"]) == 1
    assert ocr["qrPayloads"][0]["rawContent"] == "https://iphone14-winner-claim-now.xyz/claim"
    assert "https://iphone14-winner-claim-now.xyz/claim" in ocr["detectedUrls"]

    combined_message = f"{ocr['extractedText']}\n{ocr['qrPayloads'][0]['rawContent']}"
    analyze_resp = client.post(
        "/api/v1/analyze",
        json={"input": combined_message, "language": "en", "saveToHistory": False},
    )
    assert analyze_resp.status_code == 200
    analysis = analyze_resp.json()
    assert analysis["verdict"] == "DANGEROUS"
    assert analysis["scamCategoryKey"] == "lottery_scam"
    rule_ids = {r["id"] for r in analysis["ruleHits"]}
    assert "qr-prize-trap" in rule_ids or "reward-lottery-lure" in rule_ids
    assert analysis["urlAnatomyList"][0]["registeredDomain"] == "iphone14-winner-claim-now"
    assert analysis["urlAnatomyList"][0]["tld"].lstrip(".") == "xyz"


def test_blurred_unreadable_qr_reports_honest_failure_without_fabrication(client: TestClient) -> None:
    qr_img = _make_qr_pil("https://real-unseen-url.example/test", scale=5)
    canvas = Image.new("RGB", (420, 420), color="#FFFFFF")
    canvas.paste(qr_img, (80, 80))
    # Severely blur QR modules so finder box still hints at QR geometry while payload cannot decode
    blurred = canvas.filter(ImageFilter.GaussianBlur(radius=4.5))

    buf = io.BytesIO()
    blurred.save(buf, format="JPEG", quality=65)

    ocr_resp = client.post(
        "/api/v1/ocr/scan",
        files={"file": ("blurry_qr.jpg", buf.getvalue(), "image/jpeg")},
        data={"language": "en", "ocrLangs": "eng+hin"},
    )
    assert ocr_resp.status_code == 200
    ocr = ocr_resp.json()
    assert ocr["qrPayloads"] == []
    assert ocr["detectedUrls"] == []
    assert ocr["qrDecodeStatus"] in {"unreadable", "not_detected"}
    if ocr["qrDecodeStatus"] == "unreadable":
        assert any("could not be decoded" in w["en"].lower() for w in ocr["warnings"])


def test_safe_messages_and_benign_phone_or_qr_stay_low_risk(client: TestClient) -> None:
    safe_samples = [
        "Your OTP for SBI netbanking login is 482910. Never share OTP with anyone.",
        "Call Mohan on 9714275760 tomorrow morning for college lab notes.",
        "Scan QR code at front desk to download the canteen lunch menu.",
    ]
    for msg in safe_samples:
        res = client.post(
            "/api/v1/analyze",
            json={"input": msg, "language": "en", "saveToHistory": False},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["verdict"] == "SAFE"
        assert body["riskScore"] == 0
