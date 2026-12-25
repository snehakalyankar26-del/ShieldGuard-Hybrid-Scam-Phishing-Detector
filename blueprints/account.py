"""
blueprints/account.py
---------------------
User Profile management (edit name, change password, delete account)
and personal Trusted Allowlist (reduce false positives on known domains/emails).
"""

from __future__ import annotations

import re
from datetime import datetime

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db
from security import is_valid_email, login_required, validate_password_strength, verify_csrf

account_bp = Blueprint("account", __name__)


@account_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    uid = g.user["id"]

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token.", "danger")
            return redirect(url_for("account.profile"))

        action = request.form.get("action", "")
        if action == "update_name":
            new_name = request.form.get("full_name", "").strip()
            if len(new_name) < 2:
                flash("Full name must be at least 2 characters.", "danger")
            else:
                db.execute("UPDATE users SET full_name = ? WHERE id = ?", (new_name, uid))
                db.commit()
                flash("Profile name updated successfully.", "success")
            return redirect(url_for("account.profile"))

        if action == "change_password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            user_row = db.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
            if not user_row or not check_password_hash(user_row["password_hash"], current_pw):
                flash("Current password is incorrect.", "danger")
            elif (pw_err := validate_password_strength(new_pw)) is not None:
                flash(pw_err, "danger")
            elif new_pw != confirm_pw:
                flash("New passwords do not match.", "danger")
            else:
                db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pw), uid))
                db.commit()
                flash("Password changed successfully.", "success")
            return redirect(url_for("account.profile"))

        if action == "delete_account":
            pw = request.form.get("confirm_delete_password", "")
            user_row = db.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
            if not user_row or not check_password_hash(user_row["password_hash"], pw):
                flash("Incorrect password. Account deletion cancelled.", "danger")
                return redirect(url_for("account.profile"))
            db.execute("DELETE FROM users WHERE id = ?", (uid,))
            db.commit()
            session.clear()
            flash("Your account and all associated scan records were deleted permanently.", "info")
            return redirect(url_for("auth.login"))

    stats = db.execute(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk,
               COALESCE(AVG(risk_score), 0) AS avg_score
        FROM scans WHERE user_id = ?
        """,
        (uid,),
    ).fetchone()
    trusted_count = int(db.execute("SELECT COUNT(*) FROM trusted_items WHERE user_id = ?", (uid,)).fetchone()[0])

    return render_template(
        "profile.html",
        active_page="profile",
        stats={
            "total": int(stats["total"]),
            "high_risk": int(stats["high_risk"]),
            "avg_score": round(float(stats["avg_score"]), 1),
            "trusted_count": trusted_count,
        },
    )


@account_bp.route("/trusted", methods=["GET", "POST"])
@login_required
def trusted():
    db = get_db()
    uid = g.user["id"]

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token.", "danger")
            return redirect(url_for("account.trusted"))

        item_type = request.form.get("item_type", "domain").strip().lower()
        value = request.form.get("value", "").strip().lower()
        note = request.form.get("note", "").strip()[:120]

        if item_type not in ("domain", "email"):
            flash("Invalid allowlist item type.", "danger")
        elif item_type == "email" and not is_valid_email(value):
            flash("Please enter a valid email address.", "danger")
        elif item_type == "domain" and not re.match(r"^[a-z0-9.\-]+\.[a-z]{2,}$", value):
            flash("Please enter a valid domain name (e.g. college.edu.in).", "danger")
        else:
            created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                db.execute(
                    "INSERT INTO trusted_items (user_id, item_type, value, note, created_at) VALUES (?, ?, ?, ?, ?)",
                    (uid, item_type, value, note, created_at),
                )
                db.commit()
                flash(f"Added '{value}' to your trusted allowlist.", "success")
            except Exception:
                flash(f"'{value}' is already in your trusted allowlist.", "warning")
        return redirect(url_for("account.trusted"))

    items = db.execute(
        "SELECT id, item_type, value, note, created_at FROM trusted_items WHERE user_id = ? ORDER BY created_at DESC",
        (uid,),
    ).fetchall()
    return render_template("trusted.html", active_page="trusted", items=items)


@account_bp.route("/trusted/delete/<int:item_id>", methods=["POST"])
@login_required
def delete_trusted(item_id: int):
    if not verify_csrf():
        flash("Invalid or expired session token.", "danger")
        return redirect(url_for("account.trusted"))
    db = get_db()
    db.execute("DELETE FROM trusted_items WHERE id = ? AND user_id = ?", (item_id, g.user["id"]))
    db.commit()
    flash("Removed item from trusted allowlist.", "success")
    return redirect(url_for("account.trusted"))
