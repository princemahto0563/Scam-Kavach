import io
import logging
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import zxingcpp
from app.config import Settings
from app.core.ocr_scanner import MAX_UPLOAD_BYTES, mask_phone_number
from app.main import create_app


def _load_font(size: int = 28, prefer_hindi: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ["/System/Library/Fonts/Kohinoor.ttc", "/System/Library/Fonts/Supplemental/Arial Unicode.ttf"]
        if prefer_hindi
        else [
            "/System/Library/Fonts/Helvetica.ttc",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Kohinoor.ttc",
        ]
    )
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                continue
    return ImageFont.load_default()


def _make_text_image_bytes(lines: list[str], fmt: str = "PNG", prefer_hindi: bool = False) -> bytes:
    img = Image.new("RGB", (1100, 360), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = _load_font(size=30, prefer_hindi=prefer_hindi)
    y = 40
    for line in lines:
        draw.text((40, y), line, fill=(10, 15, 25), font=font)
        y += 58
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def _make_qr_image_bytes(payload: str, caption: str | None = None) -> bytes:
    bc = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    arr = np.asarray(bc.to_image(scale=8))
    qr_pil = Image.fromarray(arr).convert("RGB")
    canvas = Image.new("RGB", (qr_pil.width + 120, qr_pil.height + 160), color=(255, 255, 255))
    canvas.paste(qr_pil, (60, 40))
    if caption:
        draw = ImageDraw.Draw(canvas)
        draw.text((40, qr_pil.height + 65), caption, fill=(20, 20, 20), font=_load_font(24))
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def make_client(tmp_path: Path) -> TestClient:
    settings = Settings(sqlite_db_path=str(tmp_path / "ocr_test.db"))
    return TestClient(create_app(settings))


def test_valid_png_and_jpeg_ocr_entity_extraction_and_masking(tmp_path: Path) -> None:
    png_bytes = _make_text_image_bytes(
        [
            "Dear SBI Customer verify OTP now",
            "Visit http://sbi-kyc-verify-now.xyz/login",
            "UPI: fraudhelper@oksbi  Call: +91 9876543210",
        ],
        fmt="PNG",
    )
    jpg_bytes = _make_text_image_bytes(
        [
            "India Post Notice pay Rs. 25 fee",
            "Open https://indiapost-parcel-fee.top/track",
        ],
        fmt="JPEG",
    )

    with make_client(tmp_path) as client:
        # Mock HTTP outbound attempts to confirm QR/OCR never calls network
        with patch("httpx.AsyncClient.get", side_effect=AssertionError("OCR must never fetch URLs")):
            res_png = client.post(
                "/api/v1/ocr/scan",
                files={"file": ("scam.png", png_bytes, "image/png")},
                data={"language": "en", "ocrLangs": "eng"},
            )
            assert res_png.status_code == 200
            data = res_png.json()
            assert "sbi" in data["extractedText"].lower()
            assert any(u.lower() == "http://sbi-kyc-verify-now.xyz/login" for u in data["detectedUrls"])
            assert "fraudhelper@oksbi" in data["detectedUpiIds"]
            assert data["detectedPhonesMasked"] == ["+91******3210"]
            assert "9876543210" not in "|".join(data["detectedPhonesMasked"])

            res_jpg = client.post(
                "/api/v1/ocr/scan",
                files={"file": ("courier.jpg", jpg_bytes, "image/jpeg")},
                data={"language": "en", "ocrLangs": "eng"},
            )
            assert res_jpg.status_code == 200
            jpg_data = res_jpg.json()
            assert any("indiapost-parcel-fee.top" in u for u in jpg_data["detectedUrls"])

            # Pipe extracted OCR text into existing /api/v1/analyze pipeline
            analyze_res = client.post(
                "/api/v1/analyze",
                json={"input": data["extractedText"], "language": "en", "saveToHistory": False},
            )
            assert analyze_res.status_code == 200
            assert analyze_res.json()["verdict"] == "DANGEROUS"


def test_hindi_devanagari_ocr_extraction_and_honest_warning(tmp_path: Path) -> None:
    hi_bytes = _make_text_image_bytes(
        [
            "सूचना: आपका खाता बंद हो जाएगा",
            "कृपया OTP साझा करें",
        ],
        fmt="PNG",
        prefer_hindi=True,
    )
    with make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("hindi_scam.png", hi_bytes, "image/png")},
            data={"language": "hi", "ocrLangs": "eng+hin"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "hin" in body["ocrLanguagesUsed"]
        assert body["hindiTextDetected"] is True
        assert any("hindi" in w["en"].lower() or "ocr" in w["en"].lower() for w in body["warnings"])


def test_qr_decoding_url_unvisited_and_upi_sensitive(tmp_path: Path) -> None:
    url_qr = _make_qr_image_bytes("http://sbi-kyc-verify-now.xyz/yono/login", "Scan for KYC")
    upi_qr = _make_qr_image_bytes("upi://pay?pa=scammerpay@okicici&pn=PrizeClaim&am=1999&cu=INR")

    with make_client(tmp_path) as client:
        with patch("httpx.AsyncClient.get", side_effect=AssertionError("QR URLs must never be visited")):
            res_url = client.post(
                "/api/v1/ocr/scan",
                files={"file": ("qr_url.png", url_qr, "image/png")},
                data={"language": "en", "ocrLangs": "eng"},
            )
            assert res_url.status_code == 200
            d_url = res_url.json()
            assert len(d_url["qrPayloads"]) == 1
            assert d_url["qrPayloads"][0]["rawContent"] == "http://sbi-kyc-verify-now.xyz/yono/login"
            assert "http://sbi-kyc-verify-now.xyz/yono/login" in d_url["detectedUrls"]
            assert d_url["containsPaymentQr"] is False

            # Explicit user-triggered scan of decoded QR URL works through /analyze
            scan_qr = client.post(
                "/api/v1/analyze",
                json={"input": d_url["qrPayloads"][0]["rawContent"], "language": "en", "saveToHistory": False},
            )
            assert scan_qr.status_code == 200
            assert scan_qr.json()["verdict"] == "DANGEROUS"

            # UPI Payment QR marks sensitive and does NOT auto-store in SQLite history
            res_upi = client.post(
                "/api/v1/ocr/scan",
                files={"file": ("upi_qr.png", upi_qr, "image/png")},
                data={"language": "en", "ocrLangs": "eng"},
            )
            assert res_upi.status_code == 200
            d_upi = res_upi.json()
            assert d_upi["containsPaymentQr"] is True
            assert d_upi["qrPayloads"][0]["isPaymentUri"] is True
            assert d_upi["qrPayloads"][0]["isSensitive"] is True
            assert "scammerpay@okicici" in d_upi["detectedUpiIds"]
            assert any("payment qr" in w["en"].lower() for w in d_upi["warnings"])

        # Ensure SQLite scan history remains empty (no auto-saving of QR/OCR uploads)
        assert client.get("/api/v1/history").json()["total"] == 0


def test_oversized_invalid_mime_corrupt_no_persistence_and_no_sensitive_logs(tmp_path: Path, caplog) -> None:
    caplog.set_level(logging.DEBUG)

    with make_client(tmp_path) as client:
        # 1. Oversized (> 5 MB)
        oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (MAX_UPLOAD_BYTES + 128))
        res_big = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("huge.png", oversized, "image/png")},
        )
        assert res_big.status_code == 413

        # 2. Invalid MIME (SVG script payload)
        res_svg = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("evil.svg", b'<svg onload="alert(1)"></svg>', "image/svg+xml")},
        )
        assert res_svg.status_code == 415

        # 3. Spoofed MIME with HTML magic bytes
        res_fake = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("fake.png", b"<html><script>alert(1)</script></html>", "image/png")},
        )
        assert res_fake.status_code == 415

        # 4. Corrupt truncated PNG
        res_corrupt = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("broken.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbroken", "image/png")},
        )
        assert res_corrupt.status_code == 400

        # 5. Run valid sensitive scan and verify zero sensitive logs & zero saved image files
        secret_phone = "9876501234"
        secret_upi = "privateid@okaxis"
        secret_url = "http://secret-phish-token-999.xyz/claim"
        sensitive_img = _make_text_image_bytes(
            [f"UPI {secret_upi}", f"Call +91 {secret_phone}", secret_url],
            fmt="PNG",
        )
        ok_resp = client.post(
            "/api/v1/ocr/scan",
            files={"file": ("sensitive_user_shot.png", sensitive_img, "image/png")},
        )
        assert ok_resp.status_code == 200

    # Verify zero screenshot artifacts stored inside tmp_path (data dir) or workspace
    saved_images = list(tmp_path.glob("*.png")) + list(tmp_path.glob("*.jpg")) + list(tmp_path.glob("*.jpeg"))
    assert saved_images == []

    # Verify logs contain zero sensitive content
    log_dump = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_phone not in log_dump
    assert secret_upi not in log_dump
    assert secret_url not in log_dump
    assert mask_phone_number("+91 9876543210") == "+91******3210"
