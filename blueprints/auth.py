"""
blueprints/auth.py
------------------
Authentication routes: /register, /login (with rate limiting), /logout (POST-only).
"""

from __future__ import annotations

import re
from datetime import datetime

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db
from security import (
    get_client_ip,
    get_csrf_token,
    is_login_locked,
    is_valid_email,
    record_login_attempt,
    validate_password_strength,
    verify_csrf,
)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def index():
    if g.user is not None:
        return redirect(url_for("scanners.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("scanners.dashboard"))

    form_data = {"full_name": "", "username": "", "email": ""}
    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired form session. Please try again.", "danger")
            return render_template("register.html", form_data=form_data), 400

        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        form_data = {"full_name": full_name, "username": username, "email": email}
        error = None

        if not full_name or len(full_name) < 2:
            error = "Please enter your full name (at least 2 characters)."
        elif not re.match(r"^[a-z0-9_]{3,24}$", username):
            error = "Username must be 3–24 characters using lowercase letters, numbers, or underscores."
        elif not is_valid_email(email):
            error = "Please enter a valid email address."
        elif (pw_err := validate_password_strength(password)) is not None:
            error = pw_err
        elif password != confirm_password:
            error = "Passwords do not match."

        if error is None:
            db = get_db()
            existing = db.execute(
                "SELECT id FROM users WHERE username = ? OR email = ?",
                (username, email),
            ).fetchone()
            if existing:
                error = "An account with that username or email already exists."
            else:
                hashed = generate_password_hash(password)
                created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                db.execute(
                    """
                    INSERT INTO users (full_name, username, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (full_name, username, email, hashed, created_at),
                )
                db.commit()
                flash("Account created successfully! Please log in.", "success")
                return redirect(url_for("auth.login"))

        flash(error, "danger")

    return render_template("register.html", form_data=form_data)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("scanners.dashboard"))

    identifier = ""
    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired form session. Please try again.", "danger")
            return render_template("login.html", identifier=identifier), 400

        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")
        ip_addr = get_client_ip()

        if not identifier or not password:
            flash("Please enter your username/email and password.", "danger")
            return render_template("login.html", identifier=identifier), 400

        locked, retry_after = is_login_locked(identifier, ip_addr)
        if locked:
            flash(
                f"Too many failed login attempts. Please wait {retry_after} seconds before trying again.",
                "danger",
            )
            return render_template("login.html", identifier=identifier), 429

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            record_login_attempt(identifier, ip_addr, succeeded=False)
            flash("Invalid username/email or password.", "danger")
            return render_template("login.html", identifier=identifier), 401

        record_login_attempt(identifier, ip_addr, succeeded=True)
        session.clear()
        session["user_id"] = user["id"]
        get_csrf_token()
        flash(f"Welcome back, {user['full_name']}!", "success")

        next_page = request.args.get("next", "")
        if next_page and next_page.startswith("/") and not next_page.startswith("//"):
            return redirect(next_page)
        return redirect(url_for("scanners.dashboard"))

    return render_template("login.html", identifier=identifier)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """POST-only logout with CSRF verification to prevent forced-logout CSRF."""
    if not verify_csrf():
        flash("Invalid or expired session token.", "danger")
        return redirect(url_for("scanners.dashboard") if g.user else url_for("auth.login"))
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))
