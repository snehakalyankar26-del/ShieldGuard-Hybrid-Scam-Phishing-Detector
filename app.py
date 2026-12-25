"""
app.py
------
Main Flask application factory & entrypoint for the
Personal Digital Safety and Scam Detection System (ShieldGuard).

Architecture:
- db.py               -> SQLite schema, connection & trusted allowlist helpers
- security.py         -> CSRF, password policy, login lockout & auth decorators
- detector.py         -> Weighted rule-based analyzers (English + Hinglish/Marathi)
- ml_classifier.py    -> Hybrid scikit-learn TF-IDF + LogisticRegression classifier
- media_scanner.py    -> QR/UPI URI parser, optional OCR/CV decoder, SSRF-safe URL expander
- pdf_report.py       -> ReportLab PDF Safety Report generator
- blueprints/         -> Modular routes (auth, scanners, history, account)

Author: Final-Year Diploma in Computer Engineering Project (MSBTE)
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, Response, g, render_template, session

from blueprints.account import account_bp
from blueprints.auth import auth_bp
from blueprints.history import history_bp
from blueprints.scanners import scanners_bp
from db import close_db, get_db, init_db as _init_db
from detector import DISCLAIMER_TEXT
from security import get_csrf_token

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "safety.db"
SECRET_KEY_PATH = DATABASE_DIR / ".secret_key"

DATABASE_DIR.mkdir(parents=True, exist_ok=True)


def _load_secret_key() -> str:
    """Load SECRET_KEY from environment or persist a generated local key."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if SECRET_KEY_PATH.exists():
        stored = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    SECRET_KEY_PATH.write_text(generated, encoding="utf-8")
    return generated


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    DATABASE=str(DATABASE_PATH),
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB request/upload limit
)

# Register modular Blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(scanners_bp)
app.register_blueprint(history_bp)
app.register_blueprint(account_bp)

# Database teardown
app.teardown_appcontext(close_db)


def init_db() -> None:
    """Initialize SQLite schema using the currently configured DATABASE path."""
    _init_db(app.config["DATABASE"])


@app.context_processor
def inject_globals() -> dict[str, Any]:
    """Expose common variables (CSRF token, disclaimer, current user) to all templates."""
    return {
        "csrf_token": get_csrf_token(),
        "disclaimer_text": DISCLAIMER_TEXT,
        "current_user": g.get("user"),
    }


@app.before_request
def load_logged_in_user() -> None:
    """Load the logged-in user record into flask.g on every request."""
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        row = get_db().execute(
            "SELECT id, full_name, username, email, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        g.user = row
        if row is None:
            session.clear()


@app.after_request
def add_security_headers(response: Response) -> Response:
    """Attach hardened cybersecurity HTTP response headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    return response


@app.errorhandler(404)
def page_not_found(error):
    return (
        render_template(
            "error.html",
            code=404,
            title="Page Not Found",
            message="The page you requested does not exist.",
        ),
        404,
    )


@app.errorhandler(500)
def internal_error(error):
    return (
        render_template(
            "error.html",
            code=500,
            title="Internal Server Error",
            message="Something went wrong on the server. Please try again.",
        ),
        500,
    )


@app.errorhandler(413)
def payload_too_large(error):
    return (
        render_template(
            "error.html",
            code=413,
            title="Upload Too Large",
            message="Uploaded file or request exceeds the 1 MB safety limit.",
        ),
        413,
    )


# Initialize DB schema on import/startup
init_db()

# Optionally auto-seed demo/Demo@1234 with 14 sample scans on fresh deployments (e.g., Render free tier)
if os.environ.get("AUTO_SEED_DEMO", "1") == "1":
    try:
        from seed_demo import seed_database
        seed_database(app.config["DATABASE"], verbose=False)
    except Exception:
        pass


if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    print("Starting ShieldGuard — Personal Digital Safety and Scam Detection System...")
    print("Open http://127.0.0.1:5000 in your browser (debug mode:", debug_mode, ")")
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
