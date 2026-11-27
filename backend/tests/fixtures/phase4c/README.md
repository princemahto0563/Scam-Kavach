# Phase 4C Real-World Screenshot & QR Benchmark Fixtures

Place the three original hackathon test images in this directory to run automated real-poster regression benchmarks:

- `kbc_lottery_poster.jpg` — KBC + State Bank of India ₹25,00,000 WhatsApp-only lottery poster (`9714275760` / `1166`).
- `kbc_crorepati_poster.jpg` — Bilingual Hindi + English Kaun Banega Crorepati / All India Sim Card lucky draw poster.
- `fake_iphone_qr_screenshot.jpg` — Fake iPhone 14 giveaway popup / screenshot containing an embedded QR claim code.

> NOTE: No synthetic replacements for these filenames are committed here. When these files are absent, pytest explicitly marks the three real-fixture benchmark tests as `SKIPPED` while running all multi-variant poster OCR, QR crop, unreadable-QR, Hindi/English, and rule-calibration stress tests cleanly.
