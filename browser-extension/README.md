# SCAM KAVACH — Lightweight Browser Extension (Manifest V3)

**Tagline:** *Pehle Jaanch. Phir Vishwas.*

A minimal, privacy-preserving Chrome / Chromium extension that checks the active website URL **only when you click** **"Check Current Website"** and connects directly to your existing SCAM KAVACH FastAPI backend.

## Privacy & Least-Privilege Guarantees

- **Permissions:** Strictly `activeTab` and `storage` only.
- **No background tracking:** Does **not** request `tabs`, `history`, `cookies`, `webRequest`, `<all_urls>`, or content scripts.
- **User-triggered only:** Reads `activeTab` URL strictly after clicking **Check Current Website**.
- **No history persistence from popup:** Sends `{ input: tabUrl, language, saveToHistory: false }` to `POST /api/v1/analyze` so your everyday browsing URLs are not stored in SQLite history automatically.
- **Honest fail-closed errors:** When the backend is offline or unreachable, the extension shows **"Unable to check right now"** and never falsely marks a website as `SAFE`.

## Load Unpacked in Chrome (Local Demo)

1. Start the SCAM KAVACH FastAPI backend and Vite frontend (or use your hosted HTTPS URLs).
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `browser-extension/` directory in this repository.
5. Click the SCAM KAVACH shield icon in the Chrome toolbar, open any `http://` or `https://` tab, and click **Check Current Website**.

## Production Configuration (HTTPS)

Do **not** leave `http://127.0.0.1:8000` or `http://localhost:5173` in production use:

1. Open **Backend & App URL Settings** inside the extension popup.
2. Set **Backend API Base URL** to your HTTPS FastAPI deployment (for example `https://api.scamkavach.example.com`).
3. Set **SCAM KAVACH Web App URL** to your HTTPS PWA deployment (for example `https://scamkavach.example.com`).
4. Ensure your FastAPI `CORS_ORIGINS` / `CORS_ORIGIN_REGEX` allows your extension ID (`chrome-extension://<your-extension-id>`) and HTTPS frontend origin.
