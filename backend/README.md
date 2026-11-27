# SCAM KAVACH — Backend Service (SW-16)

FastAPI + Pydantic v2 + SQLite backend for explainable phishing link and scam message inspection.

## Setup & Startup (Python 3.13)

```bash
cd backend
/opt/homebrew/bin/python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Interactive OpenAPI docs when running locally:
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

## Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Service status, active rule engine status, pending ML status (`pending_training`), SQLite count, and `zeroFetchPolicy: "enforced"`. |
| `POST` | `/api/v1/analyze` | Analyzes a URL or message (`input`, `language`, optional `sampleId`, `saveToHistory`) and returns a `ScanResult`-compatible camelCase JSON payload with JS UTF-16 `startIndex`/`endIndex` annotation offsets. |
| `GET` | `/api/v1/history` | Lists persisted SQLite scan records (`?verdict=SAFE\|SUSPICIOUS\|DANGEROUS&limit=25`). |
| `DELETE` | `/api/v1/history` | Clears stored SQLite scan history. |

## Running Tests

```bash
cd backend
.venv/bin/pytest -v
```

## Security Guarantees

- Submitted URLs are **never** opened, resolved, or fetched (`tldextract` runs strictly offline with `suffix_list_urls=()`).
- Future passive reputation helpers (`app/core/security.py`, `app/core/reputation.py`) enforce HTTPS-only allowlisted intelligence hosts and reject private/loopback/link-local IPs.
- Unavailable reputation data always returns `"unavailable"` and is never reported as `"SAFE"`.
- Heuristic risk scores (`0..96`) are explicitly labeled `heuristic_rule_score`, and ML remains `pending_training` until Phase 3.3.
