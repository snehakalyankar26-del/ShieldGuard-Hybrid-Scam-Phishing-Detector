"""
security.py
-----------
Authentication, CSRF protection, password policy, login rate-limiting,
and route protection decorators for ShieldGuard.
"""

from __future__ import annotations

import re
import secrets
import time
from functools import wraps

from flask import flash, g, jsonify, redirect, request, session, url_for

from db import get_db

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 300  # 5 minutes


def get_csrf_token() -> str:
    """Return (or create) a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["_csrf_token"] = token
    return token


def verify_csrf() -> bool:
    """Verify CSRF token from form field or request header."""
    session_token = session.get("_csrf_token")
    if not session_token:
        return False
    req_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    return bool(req_token) and secrets.compare_digest(session_token, req_token)


def login_required(view):
    """Decorator to protect routes that require authentication."""
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required. Please log in."}), 401
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped_view


def is_valid_email(email: str) -> bool:
    return bool(re.match(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$", email))


def validate_password_strength(password: str) -> str | None:
    """Return an error string if weak, or None if strong enough."""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain at least one letter and one number."
    return None


def get_client_ip() -> str:
    return (request.remote_addr or "unknown").strip()[:64]


def is_login_locked(identifier: str, ip_address: str) -> tuple[bool, int]:
    """Return (is_locked, retry_after_seconds) if too many recent failed logins."""
    cutoff = time.time() - LOCKOUT_WINDOW_SECONDS
    db = get_db()
    rows = db.execute(
        """
        SELECT attempted_at FROM login_attempts
        WHERE identifier = ? AND ip_address = ? AND succeeded = 0 AND attempted_at >= ?
        ORDER BY attempted_at DESC
        """,
        (identifier, ip_address, cutoff),
    ).fetchall()
    if len(rows) >= MAX_FAILED_ATTEMPTS:
        oldest_in_window = float(rows[MAX_FAILED_ATTEMPTS - 1]["attempted_at"])
        retry_after = max(1, int(LOCKOUT_WINDOW_SECONDS - (time.time() - oldest_in_window)))
        return True, retry_after
    return False, 0


def record_login_attempt(identifier: str, ip_address: str, succeeded: bool) -> None:
    """Persist a login attempt and clear old failures on success."""
    db = get_db()
    if succeeded:
        db.execute(
            "DELETE FROM login_attempts WHERE identifier = ? AND ip_address = ?",
            (identifier, ip_address),
        )
    else:
        db.execute(
            "INSERT INTO login_attempts (identifier, ip_address, attempted_at, succeeded) VALUES (?, ?, ?, 0)",
            (identifier, ip_address, time.time()),
        )
    db.commit()
