# SCAM KAVACH — Updated Technical Strategy & Implementation Architecture

**Product:** SCAM KAVACH (*"Pehle Jaanch. Phir Vishwas."*)  
**Baseline Commit Referenced:** `280ba2d` (`https://github.com/princemahto0563/Scam-Kavach`)  
**Visual Design Identity:** Editorial Indian Paper-and-Ink (`#FAF7F2` paper, `#14213D` navy ink, `#B91C1C` red-pen markings, `#15803D` verified ink), English & Hindi (`EN / हिंदी`).

---

## 1. Honest Feature Status Matrix

| Capability / Strategy Claim | Current Status | Ground-Truth Implementation Detail |
| :--- | :--- | :--- |
| Hybrid rule-based + ML engine | **Implemented & Upgraded** | Deterministic Rule Engine leads verdict/score (`0..96`); SHA-256-verified URL & Message ML classifiers run independently alongside a structured Disagreement Handler. |
| `MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED` | **Implemented & Verified** | `assess_rule_ml_evidence()` compares rules vs active ML sub-models, preserves `DANGEROUS` rule triggers, suppresses misleading green `SAFE` stamps on mixed evidence, and itemizes conflicting signals in EN/HI. |
| External Threat Intelligence (GSB / VirusTotal) | **Optional Modular Interface Ready (Inactive by Default)** | `POST /api/v1/threat-intel` (`reputation.py`) implements opt-in `GoogleSafeBrowsingProvider` & `VirusTotalProvider` behind server-side keys, `userConsent=True`, timeouts, rate limits, and TTL caching. Returns `not_configured` / `consent_required` when inactive. |
| ML Model Family | **TF-IDF + Logistic Regression** *(Not XGBoost / Random Forest)* | Trained with `scikit-learn` (`TfidfVectorizer` + `UrlLexicalExtractor` / word+char n-grams + `LogisticRegression`), verified via SHA-256 on load (`ml_classifier.py`). |
| Domain Age & Punycode Detection | **Implemented** | Lexical IDN/Punycode, Unicode homograph, & brand edit-distance diff (`url_analyzer.py`, `domain_intel.py`), plus opt-in NIXI/IANA/Verisign RDAP age lookup with SSRF guard & SQLite cache. |
| Screenshot OCR & QR Extraction | **Implemented** | Local in-memory Pillow + `pytesseract` (`eng+hin`) + multi-pass `zxing-cpp` (`ocr_scanner.py`) with 5 MB cap, MIME/header validation, phone/UPI/URL extraction, and editable text review. |
| Family Alert Privacy Masking | **Implemented & Hardened** | `stripSensitiveEntitiesFromAlertText()` masks URLs, UPI/email handles, phones, labeled OTP/PIN codes, and long digit runs; `FamilyAlertSection.tsx` copies/shares strictly scrubbed text. |
| Feature Phone SMS / IVR Module | **Implemented Prototype (Simulated Only)** | Reuses main `/api/v1/analyze` pipeline for <=160-char EN/HI SMS warnings + 5 DTMF IVR awareness scripts. Does **not** send real carrier SMS or PSTN audio calls yet. |
| Scan History Storage | **Standard Plain SQLite** *(Not Encrypted at Rest)* | Local persistence in `sqlite3` (`backend/app/db/history_store.py`) when `saveToHistory=True`, plus browser `localStorage` fallback. Plain SQLite is **not** encrypted at rest. |
| Chrome Extension (MV3) | **User-Triggered Popup Only** *(No Pre-Nav Blocking Overlay)* | Uses strictly `activeTab` and `storage` permissions (`browser-extension/`). Checks active tab URL only on click with `saveToHistory=false`; no content scripts or background browsing surveillance. |
| Curated Evaluation Suite | **Implemented & Reproducible** | 50 synthetic cases (`backend/tests/eval_dataset.json`) including 16 official/legitimate URLs + 32 `.invalid`/TEST-NET scam vectors + EN/HI/Devanagari coverage (`ml/evaluate_engine.py`). |
| SSRF-Protected Static Sandbox | **Implemented** | Opt-in `POST /api/v1/sandbox/inspect` (`sandbox_inspector.py`) enforces private/metadata IP rejection, single-lookup DNS IP pinning, `certifi` TLS validation, <=3 hops, <=256 KB, static HTML stripping. |

---

## 2. System Architecture Diagram

```mermaid
flowchart LR
    subgraph Clients
        PWA["Installable PWA\nReact 19 + Vite 8\nShell-only SW (no API cache)"]
        EXT["Chrome Extension MV3\nactiveTab + storage only\nManual popup click · saveToHistory=false"]
    end

    subgraph FastAPI ["FastAPI Backend (backend/app)"]
        API["REST Endpoints (/api/v1/*)\nCache-Control: no-store · Rate Limited"]
        RULES["Deterministic Rule Engine\nURL Anatomy + EN/Hinglish/Hindi Phrases"]
        ML["SHA-256 Verified ML Engine\nURL LogReg + Message LogReg"]
        DISAGREE["Evidence Disagreement Handler\nMIXED EVIDENCE Synthesis"]
        OCR["In-Memory OCR & QR\nTesseract eng+hin + zxing-cpp"]
        INTEL["Opt-In Inspectors\nRDAP · SSRF Sandbox · Threat Intel"]
        DB["Standard SQLite\nscan_history · rdap_cache"]
    end

    PWA -->|"POST /api/v1/analyze\n(HTTPS / CORS)"| API
    EXT -->|"POST /api/v1/analyze\nsaveToHistory: false"| API
    EXT -.->|"?inspect=url#analyze"| PWA

    API --> RULES
    API --> ML
    RULES --> DISAGREE
    ML --> DISAGREE
    API --> OCR
    API --> INTEL
    API -->|"Only if saveToHistory=true"| DB
```

---

## 3. Technology Stack & Model Benchmarks

### Core Stack
- **Frontend & PWA:** React 19, TypeScript, Vite 8, Tailwind CSS v4, custom shell-only Service Worker ([public/sw.js](../public/sw.js)), [public/manifest.webmanifest](../public/manifest.webmanifest).
- **Browser Extension:** Chrome Manifest V3 (`popup.html`, `popup.js`, `src/api.js`), strictly `activeTab` + `storage`.
- **Backend API:** Python 3.13, FastAPI, Pydantic v2, SQLite (`sqlite3`), `httpx` / `httpcore` / `certifi`, `BeautifulSoup4`, `tldextract` (strict offline suffix mode).
- **OCR / QR:** `Pillow`, `pytesseract` (`tesseract-ocr-eng` + `tesseract-ocr-hin`), `zxing-cpp`.
- **Deployment Targets (Configured Locally):** Docker + Render ([render.yaml](../render.yaml), [backend/Dockerfile](../backend/Dockerfile)) & Firebase Hosting ([firebase.json](../firebase.json)).

### Training Corpus & Held-Out Test Benchmarks (From Saved Artifact Metadata)
1. **URL Classifier (`url-tfidf-lexical-logreg` v1.0.0)** — Trained on deduplicated PhiUSIIL Phishing URL Dataset (`232,241` rows; `162,568` train / `34,836` val / `34,837` held-out test; schema & `www.` stripped):
   - Accuracy: **0.9041** | Precision: **0.9481** | Recall: **0.8161** | F1: **0.8771**
   - Known caveat: lexical model without live HTML/age can flag unfamiliar Indian `.gov.in` / `.sbi` domains conservatively (`mixed_evidence` handles these safely).
2. **Message Classifier (`message-word-char-tfidf-logreg` v1.0.0)** — Trained on UCI SMS Spam (`5,160` deduplicated rows) + `87` non-UCI Hinglish financial scam rows (`5,247` total; `788` held-out test):
   - Accuracy: **0.9797** | Precision: **0.9074** | Recall: **0.9423** | F1: **0.9245**
   - Known caveat: `0` labelled Devanagari training samples; inputs with `>= 25%` Devanagari ratio cleanly skip ML (`status="unsupported_script"`) and rely on Hindi deterministic rules.

### Independent 50-Case Synthetic Evaluation Suite (`backend/ml/evaluate_engine.py`)
Evaluated on `50` synthetic cases (`16` official/safe URLs, `2` benign EN/HI messages, `32` `.invalid`/TEST-NET scam vectors across 10 fraud categories) separated from training data:
- **Confusion Matrix (Risky vs SAFE):** `TN = 18`, `FP = 0`, `FN = 0`, `TP = 32`
- **Accuracy:** `1.0000` | **Precision:** `1.0000` | **Recall:** `1.0000` | **F1:** `1.0000` | **FPR:** `0.0000` | **FNR:** `0.0000`
- **Exact severity tier match (`SAFE` vs `SUSPICIOUS` vs `DANGEROUS` minimum tier):** `48 / 50` (all 32 risky inputs detected cleanly as risky with `FN = 0`; 2 cases using RFC 2606 `.invalid` hostnames — `upi-01` scoring `49` and `courier-02` scoring `18` — flagged conservatively as `SUSPICIOUS` rather than `DANGEROUS` because rules were not overfitted to synthetic `.invalid` test phrasing).
- **Disagreement coverage:** `6 / 16` legitimate URLs accurately surfaced `mixed_evidence` (`MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED`) rather than letting URL ML override rules cleanly.
- **Verified Regression Test Suites:** `93 / 93` backend tests (`backend/.venv/bin/pytest`, 10 files) and `32 / 32` frontend unit/PWA/extension tests (`npm test`, 8 files).
- *Disclaimer:* Synthetic benchmark metrics validate regression & category coverage only; they do not represent real-world wild traffic prevalence.

---

## 4. Disagreement Handling Policy (`MIXED EVIDENCE`)

When deterministic rules and ML sub-models disagree:
1. **High-Risk Rules Preserved:** If deterministic rules verdict is `DANGEROUS` while ML scores low, the `DANGEROUS` verdict stays intact and surfaces `MIXED EVIDENCE — FURTHER VERIFICATION RECOMMENDED (High-Risk Rules Preserved)`.
2. **Never Mask Mixed Evidence as Safe:** If deterministic rules find `SAFE` (`0` hits) while an active ML sub-model predicts `SUSPICIOUS` or `DANGEROUS`, the API returns `evidenceAssessment.status = "mixed_evidence"`, and both the PWA (`RubberStampVerdict.tsx`) and Chrome Extension (`popup.js`) suppress the green `SAFE` badge and display an amber **`MIXED EVIDENCE · VERIFY`** stamp and signal breakdown.
3. **Separate Evidence Panes:** `RiskBreakdownPanel.tsx` displays Rule Engine points/explanations on the left, URL & Message ML scores/indicators on the right, and an explicit disagreement summary card above.
4. **Honest Degraded States:** `unsupported_script` (Devanagari Hindi), `ml_unavailable`, and borderline threshold confidence (`low`) are surfaced transparently without fabricating certainty.

---

## 5. Security, Privacy, Extension & Deployment Status

- **Zero-Fetch Default & SSRF Guard:** Ordinary `/api/v1/analyze` never fetches submitted URLs (`zeroFetchPolicy: "enforced"`). Opt-in `/api/v1/sandbox/inspect` & `/api/v1/domain-intel` validate public IPs (blocking loopback, RFC1918, link-local, CGNAT, NAT64 loopback, cloud metadata), pin resolved DNS IPs for TLS SNI sockets (`certifi`), strip `<script>`/event handlers, and return failures safely without ever returning `SAFE`.
- **Data Storage & PII Handling:**
  - Scan history uses **standard unencrypted SQLite** (`saveToHistory=true` in web app, `saveToHistory=false` in Chrome Extension & Feature Phone routes).
  - Screenshots stay strictly in RAM (`process_screenshot_in_memory`) and never write to disk or logs.
  - Service worker (`public/sw.js`) caches static app shell only; backend sends `Cache-Control: no-store, max-age=0` on all `/api/*` routes.
  - Family Alert scrubber strips URLs, UPI/email IDs, phone numbers, and labeled OTP/PIN codes cleanly before copy, WhatsApp share, native share, or PNG export.
- **Chrome Extension Privacy (`browser-extension/`):** Only `activeTab` and `storage`; reads tab URL solely after user clicks **Check Current Website**; no content scripts, no automatic pre-navigation overlay/blocking, and `"Unable to check right now"` fail-closed error state on outages.
- **Honest Deployment & Prototype Boundaries:**
  - Git repository initialized on `main` (`280ba2d`) and pushed to `https://github.com/princemahto0563/Scam-Kavach.git`.
  - Render (`render.yaml` + `backend/Dockerfile` + `backend/entrypoint.sh`) and Firebase Hosting (`firebase.json`) are prepared locally, while **live public cloud deployment is not active yet** pending Render authorization + Firebase dedicated project selection.
  - Feature Phone SMS/IVR remains a simulated backend/UI prototype without live telecom carrier integration.
