"""
db.py
-----
SQLite database helpers and schema management for ShieldGuard.
Includes tables for users, scans (Message/URL/Email/QR/UPI/Call), trusted allowlist,
community spam call reports, and login rate limiting.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any

from flask import current_app, g


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection."""
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """Close SQLite connection at the end of each request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: str | None = None) -> None:
    """Initialize SQLite tables safely (idempotent + auto-migrates legacy schemas)."""
    target = db_path or current_app.config["DATABASE"]
    conn = sqlite3.connect(target)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL CHECK (scan_type IN ('Message', 'URL', 'Email', 'QR/UPI', 'Call')),
            input_preview TEXT NOT NULL,
            input_data TEXT NOT NULL,
            risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
            risk_level TEXT NOT NULL CHECK (risk_level IN ('Safe', 'Suspicious', 'High Risk')),
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_scans_user_created
            ON scans (user_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS trusted_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            item_type TEXT NOT NULL CHECK (item_type IN ('domain', 'email')),
            value TEXT NOT NULL,
            note TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE (user_id, item_type, value),
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS spam_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            phone_normalized TEXT NOT NULL,
            category TEXT NOT NULL,
            note TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_spam_reports_phone
            ON spam_reports (phone_normalized);

        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempted_at REAL NOT NULL,
            succeeded INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup
            ON login_attempts (identifier, ip_address, attempted_at DESC);
        """
    )

    # Upgrade legacy scans table CHECK constraint if missing 'QR/UPI' or 'Call'
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
    ).fetchone()
    if row and row[0] and ("'QR/UPI'" not in row[0] or "'Call'" not in row[0]):
        conn.executescript(
            """
            PRAGMA foreign_keys = OFF;
            CREATE TABLE scans_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL CHECK (scan_type IN ('Message', 'URL', 'Email', 'QR/UPI', 'Call')),
                input_preview TEXT NOT NULL,
                input_data TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                risk_level TEXT NOT NULL CHECK (risk_level IN ('Safe', 'Suspicious', 'High Risk')),
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            INSERT INTO scans_new (id, user_id, scan_type, input_preview, input_data, risk_score, risk_level, result_json, created_at)
                SELECT id, user_id, scan_type, input_preview, input_data, risk_score, risk_level, result_json, created_at FROM scans;
            DROP TABLE scans;
            ALTER TABLE scans_new RENAME TO scans;
            CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans (user_id, created_at DESC);
            PRAGMA foreign_keys = ON;
            """
        )

    conn.commit()
    conn.close()


def save_scan(
    user_id: int,
    scan_type: str,
    input_preview: str,
    input_data: dict[str, Any],
    result: dict[str, Any],
    created_at: str | None = None,
) -> int:
    """Save a completed scan into SQLite and return the new scan ID."""
    preview = " ".join((input_preview or "").split())
    if len(preview) > 120:
        preview = preview[:117] + "..."

    timestamp = created_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO scans (user_id, scan_type, input_preview, input_data, risk_score, risk_level, result_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            scan_type,
            preview,
            json.dumps(input_data),
            int(result["risk_score"]),
            result["risk_level"],
            json.dumps(result),
            timestamp,
        ),
    )
    db.commit()
    return int(cursor.lastrowid)


def get_trusted_sets(user_id: int) -> tuple[set[str], set[str]]:
    """Return (trusted_domains, trusted_emails) for a user."""
    rows = get_db().execute(
        "SELECT item_type, value FROM trusted_items WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    domains: set[str] = set()
    emails: set[str] = set()
    for row in rows:
        val = str(row["value"]).strip().lower()
        if row["item_type"] == "domain":
            domains.add(val)
        else:
            emails.add(val)
    return domains, emails


def normalize_phone_key(phone: str) -> str:
    """Normalize a phone number to digits (stripping leading +91/0 for Indian 10-digit matching)."""
    digits = "".join(ch for ch in (phone or "") if ch.isdigit())
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    return digits


def get_spam_report_summary(phone: str) -> dict[str, Any]:
    """Return community spam report count & top categories for a phone number."""
    norm = normalize_phone_key(phone)
    if not norm:
        return {"count": 0, "categories": [], "normalized": ""}
    rows = get_db().execute(
        """
        SELECT category, COUNT(*) AS cnt
        FROM spam_reports
        WHERE phone_normalized = ?
        GROUP BY category
        ORDER BY cnt DESC
        """,
        (norm,),
    ).fetchall()
    total = sum(int(r["cnt"]) for r in rows)
    cats = [f"{r['category']} ({r['cnt']})" for r in rows[:3]]
    return {"count": total, "categories": cats, "normalized": norm}
