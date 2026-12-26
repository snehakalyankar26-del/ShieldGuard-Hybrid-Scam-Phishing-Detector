# ShieldGuard — Hybrid Scam & Phishing Detector

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-2563eb?style=for-the-badge&logo=render&logoColor=white)](https://shieldguard-hybrid-scam-phishing-detector.onrender.com)

> ShieldGuard is a hybrid web app that detects scam messages (English, Hinglish & Marathi), phishing URLs, spoofed emails, and fake QR/UPI payment codes using weighted heuristics and scikit-learn ML. Includes risk scoring, trusted allowlist, PDF/CSV reports, cyber safety quiz, browser extension, and offline standalone HTML.

### Live Deployment
- **URL:** [https://shieldguard-hybrid-scam-phishing-detector.onrender.com](https://shieldguard-hybrid-scam-phishing-detector.onrender.com)
- **Demo Login:** Username `demo` | Password `Demo@1234` *(auto-seeded with 14 sample scans; free Render instances may take ~30–50s to wake up)*

Built as a **Final-Year Diploma in Computer Engineering Project (MSBTE)**.

---

## Contents

- [Screenshots](#screenshots)
- [What it does for you](#what-it-does-for-you)
- [Problem statement coverage](#problem-statement-coverage)
- [System architecture](#system-architecture)
- [Quick start](#quick-start)
- [Testing](#testing)
- [Code quality](#code-quality)
- [Project structure](#project-structure)
- [Environment variables](#environment-variables)
- [Security](#security)

---

## Screenshots

| Login & Security Overview | Dashboard (Live Charts & KPIs) |
| :---: | :---: |
| ![Login](docs/screenshots/login.png) | ![Dashboard](docs/screenshots/dashboard.png) |

| Message Scanner (Hinglish + Hybrid ML) | URL Inspector |
| :---: | :---: |
| ![Message Scanner](docs/screenshots/message-scanner.png) | ![URL Scanner](docs/screenshots/url-scanner.png) |

| QR / UPI Payment Scanner | Spam Call & Fraud Number Detector |
| :---: | :---: |
| ![QR Scanner](docs/screenshots/qr-scanner.png) | ![Spam Call Detector](docs/screenshots/call-scanner.png) |

| Password Strength Checker & Generator |
| :---: |
| ![Password Checker](docs/screenshots/password-tool.png) |

---

## What it does for you

- **Hybrid Scam Message Analysis** — Inspects SMS, WhatsApp, and social messages across **English, Hinglish, and Marathi** for urgency, OTP/KYC harvesting, digital arrest intimidation, fake rewards, leetspeak obfuscation (`0tp`, `v3r1fy`), embedded URLs, and blends rule scores with a **TF-IDF + LogisticRegression** classifier.
- **Suspicious URL Inspection** — Static inspection for unencrypted HTTP, raw IP hosts, deceptive `@` masking, punycode (`xn--`), shortened URLs (`bit.ly`, `tinyurl.com`), brand impersonation, typosquatting, risky file extensions (`.apk`, `.exe`), plus optional **SSRF-safe live redirect expansion**.
- **Email Phishing Detection** — Checks free-webmail impersonation, `Reply-To` domain mismatches, alarmist subject lines, credential requests, attachment/macro lures (`.docm`, `.xlsm`), and embedded links.
- **QR / UPI & Screenshot Scanner** — Parses `upi://pay?...` payment URIs (detects refund lures, large pre-filled amounts, personal handles), URLs, or text payloads, with optional image QR/OCR hooks (`opencv-python`, `pyzbar`, `pytesseract`).
- **Spam Call & Fraud Number Detector** — Analyzes Indian `140x` telemarketers, `160x` official service lines, high-risk international prefixes, authority-vs-mobile mismatches, Digital Arrest / TRAI SIM Block / FedEx / Hinglish-Marathi voice scripts, plus a **Community Spam Report Database**.
- **Password Strength & Generator** — 100% local entropy check, crack-time estimate, weak-pattern alerts, and `crypto.getRandomValues()` passphrase generator (passwords are never saved).
- **Refreshed Aurora UI + Dark Mode** — Soft mesh gradient background, glassmorphic topbar, persistent Light/Dark mode toggle, gamified **Personal Cyber Safety Score & Badge**, **1930 Evidence Copy Card**, and **Live Threat Trends** on the Awareness Hub.
- **Trusted Allowlist & Profile Security** — Manage personal trusted domains/emails to reduce false positives, update your name, change passwords, or permanently delete your account.
- **Scan History, PDF & CSV Reports** — Search, filter, paginate (15 records/page), inspect modal breakdowns, download single-scan **PDF Safety Reports** (ReportLab), or export formula-injection-safe **CSV**.
- **Awareness Hub & Interactive Quiz** — 6 fraud-prevention guides, India National Cyber Crime Helpline (**1930**) guidance, 6-question quiz, and live ML cross-validation metrics.
- **Chrome / Edge Browser Extension (MV3)** — One-click popup checking the active tab URL against `http://127.0.0.1:5000/api/extension/check-url`.
- **Zero-Server Standalone HTML** — Double-click [`final.html`](final.html) to use the scanners, charts, `localStorage` history, CSV export, QR/UPI inspector, and quiz completely offline.

---

## Problem statement coverage

| Problem Area | How ShieldGuard Solves It |
| :--- | :--- |
| SMS / WhatsApp scams in India | Weighted rule groups covering KYC/bank lures, digital arrest threats, job/crypto bait, plus Hinglish & Marathi scam phrases. |
| Phishing & spoofed websites | Multi-signal URL parser catching typosquatting, `@` tricks, raw IPs, shorteners, suspicious TLDs, and risky downloads. |
| Email spoofing & credential theft | Header analysis (`From` vs `Reply-To`, free email impersonation), sensitive-data detection, and macro attachment alerts. |
| Fake QR / UPI collect scams | Parses `upi://pay?...` fields (`pa`, `pn`, `am`, `tn`, `mc`) and warns users that entering a UPI PIN always **deducts** money. |
| Black-box "AI" verdicts | Transparent explainability: shows rule points, matched indicators, ML scam probability, and tailored safety recommendations. |
| False positives on trusted sites | Per-user **Trusted Allowlist** lowering risk scores transparently on verified college/workplace domains and senders. |
| Evidence & reporting | One-click **PDF Safety Report** and formula-safe **CSV** exports with **1930** / `cybercrime.gov.in` reporting steps. |
| Accessibility & offline viva demos | Offline Canvas charts, zero CDN dependencies, `seed_demo.py` sample generator, and standalone [`final.html`](final.html). |

---

## System architecture

```mermaid
flowchart LR
    UI["Web UI (Jinja2 + CSS/Canvas JS)"] --> App["app.py (Flask + CSP)"]
    Ext["Chrome/Edge Extension (MV3)"] --> App
    App --> BP["blueprints/ (auth, scanners, history, account)"]
    BP --> Sec["security.py (CSRF, Lockout, PBKDF2)"]
    BP --> Det["detector.py (Weighted Rules + Regional)"]
    Det --> ML["ml_classifier.py (TF-IDF + LogReg)"]
    BP --> Media["media_scanner.py (QR/UPI, SSRF-Safe Expander)"]
    BP --> PDF["pdf_report.py (ReportLab PDF)"]
    BP --> DB["db.py (SQLite: users, scans, allowlist, attempts)"]
```

**Hybrid scoring formula (Messages):**
- Rule engine computes `rule_score` (0–100) from weighted indicators + embedded URLs.
- `ml_classifier.py` computes `ml_probability_pct` (0–100) via **TF-IDF (1–2 n-grams) + LogisticRegression**.
- Blended score: `0.72 × rule_score + 0.28 × ml_probability_pct` with guardrails so clear high-risk rule matches stay flagged and clean messages aren't falsely escalated.

**Current 5-Fold Stratified Cross-Validation Metrics (`database/scam_ml_metrics.json`):**

| Metric | Score |
| :--- | :---: |
| Accuracy | **85.9%** |
| Precision | **84.6%** |
| Recall | **91.4%** |
| F1 Score | **86.0%** |

---

## Quick start

### 1. Run the Full Flask + SQLite App

```powershell
git clone https://github.com/snehakalyankar26-del/ShieldGuard-Hybrid-Scam-Phishing-Detector.git
cd ShieldGuard-Hybrid-Scam-Phishing-Detector

pip install -r requirements.txt

# Train/refresh the hybrid ML model (auto-trains on first run if skipped)
python ml_classifier.py

# Seed a demo account with 14 realistic scans across 7 days (demo / Demo@1234)
python seed_demo.py

# Start the server
python app.py
```

Open **`http://127.0.0.1:5000`** and sign in with **`demo`** / **`Demo@1234`** (or register a new account).

### 2. Open the Standalone Offline Edition

Double-click [`final.html`](final.html) — works 100% offline in Chrome/Edge with no Python server required.

### 3. Load the Chrome / Edge Extension (MV3)

1. Start `python app.py`.
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the [`extension/`](extension/) directory.
4. Click the ShieldGuard icon on any website tab to inspect its risk score.

---

## Testing

```powershell
python test_app.py
```

Runs **22 automated unit, integration, and security tests** covering:
- Safe, suspicious, high-risk, obfuscated, **Hinglish & Marathi** messages
- **Hybrid ML** prediction availability and scoring
- URL checks (safe, shortener, phishing, raw IP + `.apk`, `@` trick, typosquatting, `javascript:` scheme)
- **QR/UPI** payment scam detection & **Trusted Allowlist** score reduction
- Email spoofing, Reply-To mismatch, and sensitive-data harvesting
- Invalid CSRF rejection (`400`), **POST-only logout** (`405`), **login lockout** (`429` after 5 failures)
- Security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`)
- SQL injection resilience & **CSV formula injection** neutralization
- **PDF report export** (`application/pdf` & `%PDF` magic header)
- **Cross-user isolation** (User B cannot access/delete User A's scans)
- Chrome/Edge extension stateless API (`/api/extension/check-url`)

---

## Code quality

- **Modular Blueprints**: Clean separation across `blueprints/auth.py`, `blueprints/scanners.py`, `blueprints/history.py`, and `blueprints/account.py`.
- **Single-responsibility helpers**: Dedicated modules for database (`db.py`), security (`security.py`), detection (`detector.py`), ML (`ml_classifier.py`), media/network (`media_scanner.py`), and PDF generation (`pdf_report.py`).
- **Offline-first UI**: Zero external CDNs; crisp Canvas charts and responsive CSS in `static/`.
- **Strict CSP compliance**: Zero inline `<script>` blocks or inline `onsubmit` handlers; confirm prompts use `data-confirm` delegation in `static/js/app.js`.
- **XSS-safe rendering**: Jinja2 auto-escaping on server templates and `escapeHtml()` helper on all dynamic client-side HTML.

---

## Project structure

```text
ShieldGuard-Hybrid-Scam-Phishing-Detector/
├── app.py                     # Flask app setup, CSP headers, blueprints & error handlers
├── db.py                      # SQLite schema, connection & trusted allowlist helpers
├── security.py                # CSRF, password policy, login lockout & decorators
├── detector.py                # Weighted rule engines (English, Hinglish & Marathi)
├── ml_classifier.py           # scikit-learn TF-IDF + LogisticRegression hybrid model
├── media_scanner.py           # QR/UPI analyzer, optional OCR/CV, SSRF-safe URL expander
├── pdf_report.py              # ReportLab single-scan PDF safety report generator
├── seed_demo.py               # Demo account & 14-scan seeder (demo / Demo@1234)
├── test_app.py                # 22 unit, E2E & security verification tests
├── final.html                 # Standalone offline single-file HTML edition
├── requirements.txt           # Python dependencies
├── blueprints/
│   ├── auth.py                # /register, /login (lockout), /logout (POST-only)
│   ├── scanners.py            # /dashboard, /scan/*, /api/scan/*, /awareness, extension API
│   ├── history.py             # /history (paginated), detail JSON, /pdf, CSV, delete, clear
│   └── account.py             # /profile & /trusted allowlist management
├── templates/                 # 13 Jinja2 HTML templates (base, auth, scanners, account, error)
├── static/
│   ├── css/style.css          # Responsive offline stylesheet
│   └── js/app.js              # Canvas charts, AJAX scanners, modal & quiz logic
├── extension/                 # Chrome / Edge Manifest V3 popup extension
│   ├── manifest.json
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── docs/screenshots/          # Captured UI screenshots for README
└── database/                  # Local SQLite DB & .secret_key (gitignored) + ML metrics
```

---

## Environment variables

All variables are optional; ShieldGuard runs cleanly offline out of the box.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SECRET_KEY` | Auto-generated in `database/.secret_key` | Flask session & CSRF signing key. |
| `FLASK_DEBUG` | `0` | Set to `1` only for local development auto-reload. |
| `SESSION_COOKIE_SECURE` | `0` | Set to `1` when serving over HTTPS in production. |
| `GOOGLE_SAFE_BROWSING_KEY` | *(unset — offline mode)* | Optional API key enabling live Google Safe Browsing checks on URL scans. |

---

## Security

- **Password hashing**: Werkzeug password hashing with a strong policy (8+ chars, letters + numbers).
- **CSRF protection**: Per-session token verified with `secrets.compare_digest()` on all forms and state-changing API routes.
- **Brute-force protection**: Persistent SQLite `login_attempts` tracking — 5 failed logins trigger a 5-minute cooldown (`HTTP 429`).
- **POST-only logout**: Blocks cross-site forced-logout attacks via `GET` links/images.
- **HTTP security headers**: `Content-Security-Policy` (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy`.
- **SQL & CSV injection safety**: Strictly parameterized SQLite queries and formula-character neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) in CSV exports.
- **SSRF protection**: Opt-in URL redirect expansion uses `HEAD`-only requests with timeout and blocks loopback, private, link-local, multicast, and reserved IP targets.
- **Secret hygiene**: `database/.secret_key` and `database/safety.db` are excluded via `.gitignore`.
- **Upload limits**: `MAX_CONTENT_LENGTH` caps uploads/requests at **1 MB**, processed in memory only.

> **Disclaimer:** Risk scores and ML probabilities are heuristic estimates intended for digital safety awareness — **not** guaranteed verdicts of safety or fraud. Always verify suspicious communications independently. If you lose money to cyber fraud in India, call **1930** immediately or report at **cybercrime.gov.in**.
