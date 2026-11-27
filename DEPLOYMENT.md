# SCAM KAVACH — Production Deployment & Operations Guide

**Brand:** SCAM KAVACH — *Pehle Jaanch. Phir Vishwas.*

This guide covers independent production hosting for the **SCAM KAVACH PWA Frontend**, **FastAPI Backend**, and **Lightweight Chrome Extension (`browser-extension/`)**.

---

## 1. Architecture & Shared Engine

- **Frontend PWA (`vite build` -> `dist/`):** Serves the React/TypeScript web application, `/manifest.webmanifest`, branded PNG icons under `/icons/`, and the strict app-shell-only `/sw.js` service worker. Built with `VITE_API_BASE_URL` pointing to your HTTPS FastAPI backend (or omitted for same-origin `/api/v1/*` reverse proxy/rewrites). **Zero `localhost` / `127.0.0.1` development URLs are embedded in production `dist/` bundles.**
- **FastAPI Backend (`backend/app/main.py`):** Powers `POST /api/v1/analyze`, ML classification, OCR + QR extraction (`tesseract-ocr` `eng+hin` + `zxing-cpp`), Domain Intelligence, Safe Sandbox Preview, and Feature Phone endpoints.
- **Chrome Extension (`browser-extension/`):** Manifest V3 popup using strictly `activeTab` and `storage`. Reads the active tab URL **only on user click**, calls the exact same shared FastAPI `/api/v1/analyze` endpoint with `saveToHistory: false`, and deep-links to `/?inspect=<url>&lang=<en|hi>#analyze`.

---

## 2. Backend Hosting & Persistent Storage (`backend/Dockerfile`)

### SQLite Persistence Requirements (Ephemeral on Free Hosting)
SCAM KAVACH stores temporary session scan history (`scan_history`) and bounded RDAP lookup caches (`rdap_cache`, `rdap_bootstrap_cache`) in SQLite (`SQLITE_DB_PATH`).

- **Render Free Web Service (Default in [render.yaml](render.yaml)):**
  Runs Docker without a Persistent Disk. Container storage (`/app/data/scam_kavach_history.db`) is **ephemeral**: restarts, redeploys, or free-tier sleep/wake cycles recreate an empty SQLite database, and previous scan history is not preserved across instances. Free instances also spin down after inactivity (cold starts can take ~30–60 seconds).
  - **`/api/v1/health` trade-off (`sqliteReady: false` with HTTP `200`):** The health endpoint uses a short `1.0s` SQLite timeout (well under Render's `5s` probe limit) and intentionally keeps returning HTTP `200 OK` (`status: "ok"`, `sqliteReady: false`) if SQLite fails or is corrupted. That keeps stateless endpoints (rule + ML `/api/v1/analyze` with `saveToHistory=false`, Feature Phone SMS, OCR, and Domain Lookalike) live instead of causing Render container restart loops; the trade-off is that Render continues routing traffic while persistent `/api/v1/history` and `saveToHistory=true` calls return HTTP `503` and the frontend visibly shows an ephemeral SQLite unavailable notice.
- **Optional Future Persistent Hosting (Paid Disk / External Volume):**
  For durable scan history later, upgrade to a paid compute plan with a persistent volume at `/app/data` (or migrate `HistoryStore` to PostgreSQL) with:
  ```env
  APP_ENV=production
  SQLITE_DB_PATH=/app/data/scam_kavach_history.db
  CORS_ORIGINS=https://your-pwa-domain.example.com
  CORS_ORIGIN_REGEX=^chrome-extension://<your-32-char-extension-id>$
  ```

### Security Defaults in `APP_ENV=production`
- Interactive Swagger/ReDoc docs (`/docs`, `/redoc`, `/openapi.json`) are disabled automatically.
- `/api/v1/health` remains active for container health probes.
- All `/api/*` responses include `Cache-Control: no-store, max-age=0` and `Pragma: no-cache`, plus `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Built-in sliding-window rate limiters protect `/api/v1/domain-intel`, `/api/v1/ocr/scan`, `/api/v1/sandbox/inspect`, and `/api/v1/feature-phone/analyze-sms`.
- Never log raw submitted SMS messages, uploaded screenshots, or API keys.

### Option A — Deploy Backend to Render (Included [render.yaml](render.yaml))
1. Ensure your repository is pushed to GitHub/GitLab.
2. Sign in to Render (`https://dashboard.render.com`) -> **New +** -> **Blueprint** and authorize your repository.
3. Render reads [render.yaml](render.yaml):
   - Uses `plan: free` (`runtime: docker`, builds [backend/Dockerfile](backend/Dockerfile) with `dockerContext: ./backend`, installs `tesseract-ocr-eng` + `tesseract-ocr-hin`, runs [backend/entrypoint.sh](backend/entrypoint.sh) so `/app/data` is writable by non-root `appuser`).
   - Uses **ephemeral container SQLite** (no persistent disk or paid database attached; history may reset across restarts/sleep/redeploys).
   - Probes `GET /api/v1/health`.
4. Enter `CORS_ORIGINS` when prompted by the Render Blueprint UI (once Firebase Hosting URL is created, update it cleanly and trigger manual deploy if needed):
   - `APP_ENV=production`
   - `SQLITE_DB_PATH=/app/data/scam_kavach_history.db`
   - `ML_ARTIFACTS_DIR=/app/ml/artifacts`
   - `CORS_ORIGINS=https://<your-firebase-project>.web.app,https://<your-firebase-project>.firebaseapp.com`
   - `CORS_ORIGIN_REGEX=^chrome-extension://<your-32-char-extension-id>$`
5. Verify `GET https://<your-backend>.onrender.com/api/v1/health` returns `status: "ok"`.

### Option B — Deploy Backend to Google Cloud Run
*(Requires an active/open GCP Billing Account and target `PROJECT_ID`)*
```bash
gcloud config set project <YOUR_SCAM_KAVACH_PROJECT_ID>
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
gcloud run deploy scam-kavach-api \
  --source ./backend \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars "APP_ENV=production,CORS_ORIGINS=https://your-pwa-domain.web.app,CORS_ORIGIN_REGEX=^chrome-extension://[a-p]{32}$"
```

---

## 3. Frontend PWA Hosting (HTTPS Mandatory)

1. Build the production PWA with your live HTTPS backend URL:
   ```bash
   VITE_API_BASE_URL=https://your-backend-origin.example.com npm run build
   ```
2. Verify zero localhost strings exist in `dist/assets/*.js`.
3. Deploy `dist/` over HTTPS using Firebase Hosting (template in [firebase.json](firebase.json)), Vercel, Netlify, or Cloudflare Pages:
   ```bash
   # Firebase Hosting example (after creating/selecting your Firebase project):
   firebase use --add
   firebase deploy --only hosting
   ```
   [firebase.json](firebase.json) already configures `Cache-Control: no-store, max-age=0` on `/sw.js`, proper `application/manifest+json` headers on `/manifest.webmanifest`, and SPA `/index.html` rewrites.

---

## 4. Chrome Extension Setup (`browser-extension/`)

1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select `browser-extension/`.
3. Copy the assigned 32-character Extension ID (`chrome://extensions`) and set backend `CORS_ORIGIN_REGEX=^chrome-extension://<extension-id>$`.
4. Open the extension popup -> **Backend & App URL Settings** -> enter your hosted HTTPS backend URL and HTTPS PWA URL -> click **Save Settings**.

---

## 5. Local Production-Mode Dry Run

```bash
# Terminal 1 — Backend
backend/.venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# Terminal 2 — Frontend Built Bundle Preview (with local test backend env only for local preview)
VITE_API_BASE_URL=http://127.0.0.1:8000 npm run build
npm run preview -- --port 4173 --strictPort
```
Note: Before publishing `dist/` to public hosting, always rebuild with your hosted HTTPS `VITE_API_BASE_URL`.
