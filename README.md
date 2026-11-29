# CookiePulse Studio — Cookie Consent Auditor 2.0

A modern **2026 Cyber-Privacy Cookie Consent Auditor, Compliance Scorer & Interactive Cookie/CMP Studio** upgraded from a Python + Playwright audit engine into a hybrid Web App, PWA, REST API, and Android APK.

---

## What's Inside

- **Modern Privacy Compliance Engine (`compliance_analyzer.py`, `cookie_classifier.py`)**:
  - Evaluates **GDPR / ePrivacy**, **CCPA / CPRA**, **India DPDPA**, and **Cookie Security Flags**.
  - **Dark Pattern Radar**: flags pre-consent tracking cookies, missing first-layer Reject buttons, button visual prominence asymmetry, confirmshaming wording, and >13-month lifetimes.
  - **RFC 6265bis & CHIPS Linter**: audits `Secure`, `HttpOnly`, `SameSite`, `__Host-` / `__Secure-` prefixes, and third-party `Partitioned` attributes.
  - **Web Storage Audit**: inspects `localStorage` and `sessionStorage` for non-cookie tracker keys.
- **Sleek 2026 Bento Web Interface (`web/`)**:
  - Glassmorphic dark/light Bento dashboard with radial compliance gauges, interactive SVG charts, **Live Cookie Editor**, **Consent Banner & CMP Studio** (with Google Consent Mode v2 code export), **Consent Differential Lab**, and **Offline HAR / Cookie JSON Import**.
- **ASGI API Server (`app_server.py`)**:
  - Starlette + Uvicorn REST API powering live headless Playwright audits, SQLite scan history, and PDF compliance reports.
- **Auto-Guard & Real-Time Browser Shield (`privacy_guardian.py` + `extension/`)**:
  - Automatically scans websites, clicks **Reject All / Necessary Only** on cookie popups, blocks/purges tracking & suspicious cookies so they aren't saved to prevent XSS/CSRF/profiling attacks, and displays plain-English safety verdicts.
  - **Growing Cookie Knowledge Database (`cookie_database.py`)**: Automatically builds a persistent SQLite catalog of commonly used, required, and threatened cookies with their purpose and attack risks.
- **PWA + Android APK (`mobile/` + `.github/workflows/build-apk.yml`)**:
  - Installable as a Progressive Web App from the browser AND automatically built into an installable `.apk` + `CookiePulse-Extension.zip` via GitHub Actions.

---

## Quick Start (Local Desktop & Live Scanner)

Double-click `Launch_CookiePulse_Studio.bat` on Windows, or run:

```bash
venv\Scripts\python.exe app_server.py
```

This starts the API + Web UI at `http://127.0.0.1:8000` and opens it in your browser.

---

## Hosting on GitHub (Shareable URL + Android APK)

1. **Create a new GitHub repository** (e.g. `Cookie-Consent-Auditor`).
2. **Push this project** to `main`:
   ```bash
   git init
   git add .
   git commit -m "CookiePulse Studio 2.0"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/Cookie-Consent-Auditor.git
   git push -u origin main
   ```
3. **Enable GitHub Pages**:
   - Open your repo **Settings → Pages → Source** and choose **GitHub Actions**.
   - Share your live URL: `https://<YOUR_USERNAME>.github.io/Cookie-Consent-Auditor/`
4. **Download & Share the Android APK**:
   - The **Build Android APK** GitHub Action runs automatically on push and publishes `CookiePulse-Auditor.apk` under **Releases → `latest-apk`**!
   - Shareable APK link: `https://github.com/<YOUR_USERNAME>/Cookie-Consent-Auditor/releases/download/latest-apk/CookiePulse-Auditor.apk`
5. **(Optional) Cloud Playwright Backend for Live URL Scanning**:
   - Deploy this repo to **Render** (`render.yaml`) or **Hugging Face Spaces / Railway** (`Dockerfile`) and paste that URL inside **App Engine & Sharing Settings** in the Web/Android app!
