from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
import io
import re
import shutil
import time
from urllib.parse import parse_qs, urlparse
import numpy as np
from PIL import Image, ImageEnhance, ImageFilter, ImageOps, UnidentifiedImageError
import pytesseract
import zxingcpp
from app.core.url_analyzer import extract_candidate_urls
from app.schemas.scan import LocalizedText, OcrScanResponse, QrDecodedItem


MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB strict limit
MAX_IMAGE_PIXELS = 25_000_000  # Defeat PNG/JPEG decompression bombs

ALLOWED_MIME_TYPES = frozenset({"image/png", "image/jpeg", "image/jpg"})
ALLOWED_PIL_FORMATS = frozenset({"PNG", "JPEG"})
ALLOWED_OCR_LANG_MODES = frozenset({"eng", "hin", "eng+hin"})

# Cap Pillow's global decompression bomb guard explicitly
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

UPI_ID_REGEX = re.compile(
    r"\b([a-z0-9][a-z0-9._-]{1,62}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|fbl|kotak|indus|barodampay|sbi|icici|hdfc|axis|idfcbank|aubank|yesbank|airtel|jio|waicici|wahdfcbank|wasbi|postbank))\b",
    re.IGNORECASE,
)
# Matches Indian 10-digit mobile numbers with optional +91/91/0 prefix and common poster spacing/dashes.
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+?91[\s.-]?|0)?[6-9](?:\d{9}|\d{4}[\s.-]\d{5}|\d{2}[\s.-]\d{3}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{3})(?!\d)"
)
DEVANAGARI_CHAR_REGEX = re.compile(r"[\u0900-\u097F]")
DEVANAGARI_LETTER_REGEX = re.compile(r"[\u0904-\u0939\u0958-\u0961]")
ALNUM_NORMALIZE_REGEX = re.compile(r"[\W_]+", re.UNICODE)


class OcrUploadError(ValueError):
    """Structured non-sensitive upload/decoding error mapped to safe HTTP status codes."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _configure_tesseract_binary() -> str:
    for candidate in ("/opt/homebrew/bin/tesseract", "/usr/local/bin/tesseract"):
        resolved = shutil.which(candidate) or (candidate if shutil.which("tesseract") == candidate else None)
        if resolved:
            pytesseract.pytesseract.tesseract_cmd = resolved
            return resolved
    found = shutil.which("tesseract")
    if found:
        pytesseract.pytesseract.tesseract_cmd = found
        return found
    raise OcrUploadError(503, "Local Tesseract OCR engine is unavailable on this server.")


def _has_valid_magic_bytes(raw: bytes) -> bool:
    return raw.startswith(b"\x89PNG\r\n\x1a\n") or raw.startswith(b"\xff\xd8\xff")


def mask_phone_number(raw_phone: str) -> str:
    digits = re.sub(r"\D", "", raw_phone)
    if len(digits) < 6:
        return "******"
    if len(digits) >= 12 and digits.startswith("91"):
        return f"+91******{digits[-4:]}"
    return f"******{digits[-4:]}"


def extract_sensitive_and_link_entities(
    text: str,
    qr_items: list[QrDecodedItem] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """
    Extract plain-text URLs, UPI handles, and masked phone numbers from text + decoded QR strings.
    Never fetches extracted URLs or logs raw matches.
    """
    combined_parts = [text]
    if qr_items:
        for q in qr_items:
            combined_parts.append(q.rawContent)
    combined = "\n".join(combined_parts)

    urls: list[str] = []
    seen_urls: set[str] = set()
    for url in extract_candidate_urls(combined):
        if url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)

    upi_ids: list[str] = []
    seen_upi: set[str] = set()
    for match in UPI_ID_REGEX.findall(combined):
        lowered = match.lower()
        if lowered not in seen_upi:
            seen_upi.add(lowered)
            upi_ids.append(lowered)

    # Also extract UPI payee 'pa' query param cleanly without calling network
    if qr_items:
        for q in qr_items:
            if q.isPaymentUri:
                parsed = urlparse(q.rawContent)
                for pa in parse_qs(parsed.query).get("pa", []):
                    candidate = pa.strip().lower()
                    if candidate and candidate not in seen_upi:
                        seen_upi.add(candidate)
                        upi_ids.append(candidate)

    phones_masked: list[str] = []
    seen_phones: set[str] = set()
    for m in PHONE_REGEX.finditer(combined):
        masked = mask_phone_number(m.group(0))
        if masked not in seen_phones:
            seen_phones.add(masked)
            phones_masked.append(masked)

    return urls[:20], upi_ids[:15], phones_masked[:15]


def _validate_and_load_image(raw_bytes: bytes, content_type: str | None) -> Image.Image:
    if not raw_bytes:
        raise OcrUploadError(400, "Uploaded image file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise OcrUploadError(413, "Image exceeds the strict 5 MB maximum upload limit.")

    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime and mime not in ALLOWED_MIME_TYPES:
        raise OcrUploadError(415, "Unsupported image type. Upload only PNG, JPG, or JPEG images.")

    if not _has_valid_magic_bytes(raw_bytes):
        raise OcrUploadError(415, "Invalid image signature. Only genuine PNG or JPEG images are accepted.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as probe:
            probe.verify()
        img = Image.open(io.BytesIO(raw_bytes))
        img.load()
        if img.format not in ALLOWED_PIL_FORMATS:
            raise OcrUploadError(415, "Unsupported image container. Only PNG and JPEG are allowed.")
        oriented = ImageOps.exif_transpose(img).convert("RGB")
        return oriented
    except OcrUploadError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise OcrUploadError(400, "Image pixel dimensions exceed safe memory limits.") from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise OcrUploadError(400, "Corrupt or unreadable PNG/JPEG image file.") from exc


def _upscale_min_side(img: Image.Image, target_min_side: int = 640, max_scale: float = 3.0) -> Image.Image:
    w, h = img.size
    cur_max = max(w, h)
    if cur_max >= target_min_side or cur_max <= 0:
        return img
    scale = min(max_scale, target_min_side / float(cur_max))
    if scale <= 1.05:
        return img
    return img.resize((max(1, int(w * scale)), max(1, int(h * scale))), Image.Resampling.LANCZOS)


def _append_qr_results(
    results: list[zxingcpp.Result],
    items: list[QrDecodedItem],
    seen_payloads: set[str],
    has_payment_qr: bool,
    qr_boxes: list[tuple[int, int, int, int]] | None = None,
    box_offset: tuple[int, int] = (0, 0),
    box_scale: float = 1.0,
) -> bool:
    for res in results:
        raw_text = (res.text or "").strip()
        if not raw_text or raw_text in seen_payloads:
            continue
        seen_payloads.add(raw_text)
        is_upi = raw_text.lower().startswith("upi://")
        if is_upi:
            has_payment_qr = True
        urls = extract_candidate_urls(raw_text)
        fmt = str(getattr(res.format, "name", "QR_CODE"))
        if qr_boxes is not None and getattr(res, "position", None) is not None:
            try:
                pts = [
                    res.position.top_left,
                    res.position.top_right,
                    res.position.bottom_left,
                    res.position.bottom_right,
                ]
                xs = [int(p.x / box_scale) + box_offset[0] for p in pts]
                ys = [int(p.y / box_scale) + box_offset[1] for p in pts]
                qr_boxes.append((min(xs), min(ys), max(xs), max(ys)))
            except Exception:
                pass
        items.append(
            QrDecodedItem(
                format=fmt,
                rawContent=raw_text[:2000],
                extractedUrls=urls[:10],
                isPaymentUri=is_upi,
                isSensitive=is_upi,
            )
        )
    return has_payment_qr


def _find_11311_finder_spans(line: np.ndarray, high: float, low: float) -> list[tuple[int, int, float]]:
    """Return (start_idx, end_idx, unit) spans matching approximate 1:1:3:1:1 dark-light-3xDark-light-dark."""
    bits = np.empty(len(line), dtype=np.int8)
    state = 1 if line[0] >= (high + low) * 0.5 else 0
    for i, v in enumerate(line):
        if v <= low:
            state = 0
        elif v >= high:
            state = 1
        bits[i] = state

    spans: list[tuple[int, int, float]] = []
    if len(bits) < 15:
        return spans
    changes = np.flatnonzero(bits[1:] != bits[:-1]) + 1
    starts = np.concatenate(([0], changes))
    ends = np.concatenate((changes, [len(bits)]))
    runs = ends - starts
    vals = bits[starts]

    for idx in range(len(runs) - 4):
        if vals[idx] != 0:
            continue
        r0, r1, r2, r3, r4 = runs[idx : idx + 5]
        total = int(r0 + r1 + r2 + r3 + r4)
        if total < 14:
            continue
        unit = total / 7.0
        if (
            0.5 * unit <= r0 <= 1.75 * unit
            and 0.5 * unit <= r1 <= 1.75 * unit
            and 2.0 * unit <= r2 <= 4.1 * unit
            and 0.5 * unit <= r3 <= 1.75 * unit
            and 0.5 * unit <= r4 <= 1.75 * unit
        ):
            span_start = int(starts[idx])
            span_end = int(starts[idx + 4] + r4)
            spans.append((span_start, span_end, unit))
    return spans


def _has_unreadable_qr_signature(img_rgb: Image.Image) -> bool:
    """
    Detect an unreadable QR finder square only when horizontal AND vertical 1:1:3:1:1
    finder spans intersect at the same 2D monochrome box across adjacent scanlines.
    Prevents false unreadable warnings on colorful KBC collage posters without QR codes.
    """
    w, h = img_rgb.size
    if min(w, h) < 40:
        return False

    scale = 260.0 / max(w, h)
    sw, sh = max(40, int(w * scale)), max(40, int(h * scale))
    small_rgb = img_rgb.resize((sw, sh), Image.Resampling.BILINEAR)
    rgb_arr = np.asarray(small_rgb, dtype=np.int16)
    arr = np.asarray(small_rgb.convert("L"), dtype=np.float32)

    if arr.size == 0:
        return False
    low = float(np.percentile(arr, 15))
    high = float(np.percentile(arr, 85))
    if high - low < 55.0:
        return False
    dark_th = low + (high - low) * 0.35
    light_th = low + (high - low) * 0.65

    horiz_candidates: list[tuple[int, int, int, float]] = []
    for y in range(2, sh - 2, 2):
        for sx0, sx1, unit in _find_11311_finder_spans(arr[y, :], light_th, dark_th):
            horiz_candidates.append((y, sx0, sx1, unit))

    if len(horiz_candidates) < 2:
        return False

    vert_hits_by_x: dict[int, list[tuple[int, int, float]]] = {}
    for x in range(2, sw - 2, 2):
        v_spans = _find_11311_finder_spans(arr[:, x], light_th, dark_th)
        if v_spans:
            vert_hits_by_x[x] = v_spans

    confirmed_boxes = 0
    for y, hx0, hx1, h_unit in horiz_candidates:
        h_cx = 0.5 * (hx0 + hx1)
        matching_v = 0
        for x, v_spans in vert_hits_by_x.items():
            if not (hx0 <= x <= hx1 and abs(x - h_cx) <= h_unit * 1.8):
                continue
            for vy0, vy1, v_unit in v_spans:
                v_cy = 0.5 * (vy0 + vy1)
                if vy0 <= y <= vy1 and abs(y - v_cy) <= v_unit * 1.8 and 0.6 <= (h_unit / v_unit) <= 1.6:
                    # Verify finder patch is mostly neutral B&W (low chromaticity)
                    patch = rgb_arr[max(0, vy0) : min(sh, vy1), max(0, hx0) : min(sw, hx1)]
                    if patch.size > 0:
                        chroma = float(np.mean(np.max(patch, axis=2) - np.min(patch, axis=2)))
                        if chroma < 42.0:
                            matching_v += 1
                            break
        if matching_v >= 2:
            confirmed_boxes += 1
            if confirmed_boxes >= 2:
                return True

    return False


def _decode_qr_codes_in_memory(
    img_rgb: Image.Image,
) -> tuple[list[QrDecodedItem], bool, str, list[tuple[int, int, int, int]]]:
    """
    Multi-pass in-memory QR decoder using zxing-cpp across original, upscaled,
    high-contrast binarized, denoised, and cropped subregions.
    Returns (items, has_payment_qr, qr_decode_status, decoded_bboxes).
    """
    items: list[QrDecodedItem] = []
    seen_payloads: set[str] = set()
    qr_boxes: list[tuple[int, int, int, int]] = []
    has_payment_qr = False

    gray = ImageOps.autocontrast(img_rgb.convert("L"), cutoff=1)
    gray_up = _upscale_min_side(gray, target_min_side=900, max_scale=2.5)
    up_scale = gray_up.size[0] / float(max(1, img_rgb.size[0]))
    sharp_up = gray_up.filter(ImageFilter.SHARPEN)
    bin_up = sharp_up.point(lambda p: 255 if p > 128 else 0)

    full_frame_attempts: list[tuple[Image.Image, float, dict[str, object]]] = [
        (img_rgb, 1.0, {"try_rotate": True, "try_downscale": True, "try_invert": True}),
        (
            sharp_up,
            up_scale,
            {
                "try_rotate": True,
                "try_downscale": True,
                "try_invert": True,
                "try_denoise": True,
                "binarizer": zxingcpp.Binarizer.LocalAverage,
            },
        ),
        (
            bin_up,
            up_scale,
            {
                "try_rotate": True,
                "try_downscale": True,
                "try_invert": True,
                "binarizer": zxingcpp.Binarizer.GlobalHistogram,
            },
        ),
    ]

    for frame, sc, opts in full_frame_attempts:
        results = zxingcpp.read_barcodes(frame, **opts)  # type: ignore[arg-type]
        has_payment_qr = _append_qr_results(
            results, items, seen_payloads, has_payment_qr, qr_boxes=qr_boxes, box_scale=sc
        )
        if items:
            return items, has_payment_qr, "decoded", qr_boxes

    # Region crops help decode small QR badges inside tall mobile UI screenshots
    w, h = img_rgb.size
    if w >= 120 and h >= 120:
        crop_boxes = [
            (int(w * 0.15), int(h * 0.2), int(w * 0.85), int(h * 0.85)),
            (0, int(h * 0.45), w, h),
            (int(w * 0.35), int(h * 0.45), w, h),
            (0, int(h * 0.45), int(w * 0.65), h),
            (0, 0, w, int(h * 0.55)),
        ]
        for box in crop_boxes:
            crop = img_rgb.crop(box)
            crop_l = ImageOps.autocontrast(crop.convert("L"), cutoff=1)
            crop_gray = _upscale_min_side(crop_l, target_min_side=640, max_scale=3.0)
            c_scale = crop_gray.size[0] / float(max(1, crop.size[0]))
            results = zxingcpp.read_barcodes(
                crop_gray,
                try_rotate=True,
                try_downscale=True,
                try_invert=True,
                try_denoise=True,
                binarizer=zxingcpp.Binarizer.LocalAverage,
            )
            has_payment_qr = _append_qr_results(
                results,
                items,
                seen_payloads,
                has_payment_qr,
                qr_boxes=qr_boxes,
                box_offset=(box[0], box[1]),
                box_scale=c_scale,
            )
            if items:
                return items, has_payment_qr, "decoded", qr_boxes

    if _has_unreadable_qr_signature(img_rgb):
        return [], False, "unreadable", []
    return [], False, "not_detected", []


def _auto_rotate_with_osd(img_rgb: Image.Image) -> Image.Image:
    w, h = img_rgb.size
    if min(w, h) < 120:
        return img_rgb
    try:
        osd = pytesseract.image_to_osd(
            img_rgb, output_type=pytesseract.Output.DICT, timeout=3
        )
        rotate_deg = int(osd.get("rotate", 0))
        conf = float(osd.get("orientation_conf", 0.0))
        if rotate_deg in (90, 180, 270) and conf >= 1.5:
            return img_rgb.rotate(-rotate_deg, expand=True)
    except Exception:
        pass
    return img_rgb


@dataclass
class _OcrLineCandidate:
    text: str
    norm: str
    mean_conf: float
    pass_priority: int


def _normalize_line_for_dedup(line: str) -> str:
    return ALNUM_NORMALIZE_REGEX.sub("", line.lower())


def _is_meaningful_ocr_line(joined: str, norm: str, mean_c: float, pass_priority: int) -> bool:
    if not joined or not norm:
        return False
    compact_len = len(joined.replace(" ", ""))
    alnum_ratio = len(norm) / float(max(1, compact_len))
    has_digit_cluster = bool(re.search(r"\d{4,}", norm))

    if alnum_ratio < 0.45 and not has_digit_cluster:
        return False

    tokens = [tok for tok in joined.split() if _normalize_line_for_dedup(tok)]
    if len(tokens) >= 2:
        avg_tok_len = sum(len(_normalize_line_for_dedup(t)) for t in tokens) / float(len(tokens))
        if avg_tok_len < 2.15 and not has_digit_cluster:
            return False

    # Supplementary passes are pruned strictly to avoid adding graphic-emblem noise
    if pass_priority >= 1:
        if mean_c < 55.0 and not has_digit_cluster:
            return False
        if len(norm) < 3 and not has_digit_cluster:
            return False
    if pass_priority >= 2:
        if not has_digit_cluster and (mean_c < 64.0 or len(norm) < 4):
            return False
        if re.search(r"[^a-zA-Z0-9\s.,:/?=&%@+\-₹\u0900-\u097F]", joined) and mean_c < 72.0:
            return False

    return True


def _extract_lines_from_image_data(
    frame: Image.Image,
    lang: str,
    psm: int,
    pass_priority: int,
    timeout: int = 6,
) -> tuple[list[_OcrLineCandidate], list[float]]:
    data = pytesseract.image_to_data(
        frame,
        lang=lang,
        config=f"--psm {psm}",
        output_type=pytesseract.Output.DICT,
        timeout=timeout,
    )
    n = len(data.get("text", []))
    grouped: dict[tuple[int, int, int], list[tuple[str, float]]] = {}
    order: list[tuple[int, int, int]] = []
    word_confs: list[float] = []

    for i in range(n):
        word = str(data["text"][i]).strip()
        if not word:
            continue
        raw_conf = data["conf"][i]
        try:
            conf = float(raw_conf)
        except (TypeError, ValueError):
            conf = -1.0
        key = (
            int(data["block_num"][i]),
            int(data["par_num"][i]),
            int(data["line_num"][i]),
        )
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append((word, conf))

    lines: list[_OcrLineCandidate] = []
    for key in order:
        tokens = grouped[key]
        joined = " ".join(tok for tok, _ in tokens).strip()
        valid_confs = [c for _, c in tokens if c >= 0.0]
        mean_c = sum(valid_confs) / len(valid_confs) if valid_confs else 0.0
        norm = _normalize_line_for_dedup(joined)
        if not _is_meaningful_ocr_line(joined, norm, mean_c, pass_priority):
            continue
        word_confs.extend(valid_confs)
        lines.append(
            _OcrLineCandidate(
                text=joined,
                norm=norm,
                mean_conf=mean_c,
                pass_priority=pass_priority,
            )
        )

    return lines, word_confs


def _prepare_ocr_variants(img_rgb: Image.Image) -> list[tuple[str, Image.Image]]:
    """
    Build complementary preprocessed grayscale frames for plain screenshots, colored
    promotional posters (bright text on dark backgrounds), and crisp bimodal banners.
    """
    w, h = img_rgb.size
    frame = img_rgb
    max_dim = max(w, h)
    if max_dim < 1600 and max_dim > 0:
        scale = min(2.4, 1600.0 / float(max_dim))
        if scale > 1.05:
            frame = frame.resize(
                (max(1, int(w * scale)), max(1, int(h * scale))),
                Image.Resampling.LANCZOS,
            )

    gray = ImageOps.autocontrast(frame.convert("L"), cutoff=1).filter(ImageFilter.SHARPEN)
    gray_arr = np.asarray(gray, dtype=np.float32)
    mean_lum = float(np.mean(gray_arr)) if gray_arr.size else 128.0

    # Value channel captures yellow/white text cleanly even on saturated dark red/blue posters
    hsv_v = frame.convert("HSV").getchannel("V")
    hsv_v = ImageOps.autocontrast(hsv_v, cutoff=1)
    if mean_lum < 120.0:
        poster_contrast = ImageOps.invert(hsv_v)
    else:
        poster_contrast = ImageEnhance.Contrast(hsv_v).enhance(1.6)
    poster_contrast = poster_contrast.filter(ImageFilter.SHARPEN)

    # Adaptive dark-background inverted frame recovers bright headlines even on mixed posters
    inverted_gray = ImageOps.invert(gray)

    variants: list[tuple[str, Image.Image]] = [
        ("gray_std", gray),
        ("poster_contrast", poster_contrast),
    ]
    if mean_lum >= 95.0:
        # Mixed light+dark posters often keep white banner headings readable in inverted pass
        variants.append(("inverted_poster", ImageEnhance.Contrast(inverted_gray).enhance(1.4)))

    return variants


def _merge_line_candidates(candidates: list[_OcrLineCandidate]) -> tuple[str, float | None]:
    kept: list[_OcrLineCandidate] = []
    for cand in candidates:
        if len(cand.norm) <= 1 and cand.mean_conf < 45.0:
            continue
        matched_idx: int | None = None
        for idx, existing in enumerate(kept):
            if not cand.norm or not existing.norm:
                continue
            if cand.norm == existing.norm:
                matched_idx = idx
                break
            if len(cand.norm) >= 4 and len(existing.norm) >= 4:
                if (
                    cand.norm in existing.norm
                    or existing.norm in cand.norm
                    or SequenceMatcher(None, cand.norm, existing.norm).ratio() >= 0.82
                ):
                    matched_idx = idx
                    break

        if matched_idx is None:
            kept.append(cand)
        else:
            prev = kept[matched_idx]
            # Prefer longer non-truncated match if similar confidence, otherwise higher confidence
            prev_score = prev.mean_conf + min(12.0, len(prev.norm) * 0.4) + (2.0 if prev.pass_priority == 0 else 0.0)
            cand_score = cand.mean_conf + min(12.0, len(cand.norm) * 0.4)
            if cand_score > prev_score + 4.0:
                kept[matched_idx] = cand

    if not kept:
        return "", None

    cleaned_text = "\n".join(line.text for line in kept).strip()
    confs = [line.mean_conf for line in kept if line.mean_conf > 0.0]
    mean_conf = round(max(0.0, min(100.0, sum(confs) / len(confs))), 1) if confs else None
    return cleaned_text, mean_conf


def process_screenshot_in_memory(
    raw_bytes: bytes,
    content_type: str | None = None,
    ocr_lang_mode: str = "eng+hin",
) -> OcrScanResponse:
    """
    Validate PNG/JPEG screenshot purely in RAM, decode QR codes via multi-pass zxing-cpp,
    preprocess orientation/poster contrast, extract eng+hin OCR text via Tesseract multi-pass,
    and parse URLs, UPI handles, and masked phones without persisting, fabricating, or logging sensitive content.
    """
    t0 = time.perf_counter()
    if ocr_lang_mode not in ALLOWED_OCR_LANG_MODES:
        raise OcrUploadError(422, "Unsupported OCR language selection.")

    _configure_tesseract_binary()
    img_rgb = _validate_and_load_image(raw_bytes, content_type)
    warnings: list[LocalizedText] = []

    try:
        oriented_rgb = _auto_rotate_with_osd(img_rgb)
        qr_items, has_payment_qr, qr_decode_status, qr_boxes = _decode_qr_codes_in_memory(oriented_rgb)

        # Mask decoded QR matrices cleanly before OCR so module squares don't hallucinate noisy text
        ocr_source = oriented_rgb
        if qr_boxes:
            ocr_source = oriented_rgb.copy()
            from PIL import ImageDraw

            draw = ImageDraw.Draw(ocr_source)
            ow, oh = ocr_source.size
            for bx0, by0, bx1, by1 in qr_boxes:
                pad = 8
                draw.rectangle(
                    [max(0, bx0 - pad), max(0, by0 - pad), min(ow, bx1 + pad), min(oh, by1 + pad)],
                    fill=(255, 255, 255),
                )

        variants = _prepare_ocr_variants(ocr_source)

        available_langs = set(pytesseract.get_languages(config=""))
        requested_langs = [l for l in ocr_lang_mode.split("+") if l in available_langs]
        if not requested_langs:
            requested_langs = ["eng"] if "eng" in available_langs else []
        if not requested_langs:
            raise OcrUploadError(503, "No supported Tesseract OCR language packs installed.")

        lang_str = "+".join(requested_langs)
        if "hin" in ocr_lang_mode and "hin" not in available_langs:
            warnings.append(
                LocalizedText(
                    en="Hindi Tesseract traineddata was unavailable; extracted using English OCR only.",
                    hi="हिंदी Tesseract भाषा पैक उपलब्ध नहीं था; केवल अंग्रेज़ी OCR का उपयोग किया गया।",
                )
            )

        all_candidates: list[_OcrLineCandidate] = []
        raw_word_confs: list[float] = []

        # Pass 1: Standard layout OCR on primary grayscale frame
        lines_p1, confs_p1 = _extract_lines_from_image_data(variants[0][1], lang_str, psm=6, pass_priority=0)
        all_candidates.extend(lines_p1)
        raw_word_confs.extend(confs_p1)

        # Pass 2: Sparse/poster layout OCR on high-contrast/polarity-adjusted frame
        if len(variants) >= 2:
            lines_p2, confs_p2 = _extract_lines_from_image_data(
                variants[1][1], lang_str, psm=11, pass_priority=1
            )
            all_candidates.extend(lines_p2)
            raw_word_confs.extend(confs_p2)

        # Pass 3: Clean English-focused sparse pass for phone digits, prize numbers, and Latin banners
        if "eng" in available_langs:
            target_variant = variants[2][1] if len(variants) >= 3 else variants[0][1]
            lines_p3, confs_p3 = _extract_lines_from_image_data(
                target_variant, "eng", psm=11, pass_priority=2
            )
            all_candidates.extend(lines_p3)
            raw_word_confs.extend(confs_p3)

        # Fallback: automatic segmentation (--psm 3) if sparse/block passes returned nothing
        if not all_candidates:
            lines_fb, confs_fb = _extract_lines_from_image_data(
                variants[0][1], lang_str, psm=3, pass_priority=3
            )
            all_candidates.extend(lines_fb)
            raw_word_confs.extend(confs_fb)

        cleaned_text, line_conf = _merge_line_candidates(all_candidates)
        mean_conf = line_conf
        if mean_conf is None and raw_word_confs:
            mean_conf = round(max(0.0, min(100.0, sum(raw_word_confs) / len(raw_word_confs))), 1)

        has_hindi = len(DEVANAGARI_LETTER_REGEX.findall(cleaned_text)) >= 3

        if not cleaned_text:
            warnings.append(
                LocalizedText(
                    en="No readable text could be extracted cleanly from this image. You can still type visible text below to check it.",
                    hi="इस छवि से स्पष्ट पाठ नहीं निकाला जा सका। आप नीचे दिखने वाला टेक्स्ट टाइप करके भी जाँच कर सकते हैं।",
                )
            )
        elif has_hindi or (mean_conf is not None and mean_conf < 80.0):
            warnings.append(
                LocalizedText(
                    en=(
                        "Please review the extracted text before scanning—poster/screenshot OCR (especially colorful banners, "
                        "compressed numbers, or Hindi matras) can misread letters and is preserved unedited for your review."
                    ),
                    hi=(
                        "कृपया जाँच चलाने से पहले निकाले गए टेक्स्ट को पढ़कर सुधार लें—पोस्टर या स्क्रीनशॉट OCR (रंगीन बैनर, "
                        "अंक या हिंदी मात्राएँ) में अक्षर बदल सकते हैं, इसलिए टेक्स्ट को बिना बदले समीक्षा के लिए दिखाया गया है।"
                    ),
                )
            )

        if qr_decode_status == "unreadable":
            warnings.append(
                LocalizedText(
                    en="A QR-like pattern appears present, but the QR code could not be decoded cleanly (too blurry, small, or damaged).",
                    hi="छवि में QR कोड जैसा हिस्सा दिख रहा है, लेकिन धुंधला या कटा होने के कारण QR कोड डिकोड नहीं हो सका।",
                )
            )

        if has_payment_qr:
            warnings.append(
                LocalizedText(
                    en="Payment QR detected: review UPI details carefully and never scan or authorize a QR code to receive money or refunds.",
                    hi="भुगतान (UPI) QR कोड मिला: सावधानी रखें—पैसे या रिफंड पाने के लिए कभी भी QR कोड स्कैन या पिन दर्ज न करें।",
                )
            )

        detected_urls, detected_upi, detected_phones_masked = extract_sensitive_and_link_entities(
            cleaned_text, qr_items
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return OcrScanResponse(
            extractedText=cleaned_text,
            ocrLanguagesUsed=requested_langs,
            ocrConfidence=mean_conf,
            hindiTextDetected=has_hindi,
            detectedUrls=detected_urls,
            detectedUpiIds=detected_upi,
            detectedPhonesMasked=detected_phones_masked,
            qrPayloads=qr_items,
            qrDecodeStatus=qr_decode_status,  # type: ignore[arg-type]
            containsPaymentQr=has_payment_qr,
            warnings=warnings,
            processingMs=elapsed_ms,
        )
    except OcrUploadError:
        raise
    except RuntimeError as exc:
        raise OcrUploadError(504, "OCR processing exceeded safe time limits.") from exc
    except Exception as exc:
        raise OcrUploadError(400, "Unable to extract text cleanly from this image.") from exc
    finally:
        img_rgb.close()
