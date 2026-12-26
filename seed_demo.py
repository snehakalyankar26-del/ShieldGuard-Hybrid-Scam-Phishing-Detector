"""
seed_demo.py
------------
Populates a ready-to-present demo account in SQLite with realistic scans across
the last 7 days (Message, URL, Email, QR/UPI) and trusted allowlist entries so
dashboard KPIs and charts look rich immediately (including on fresh Render deploys).

Demo credentials:
    Username: demo
    Password: Demo@1234

Idempotent: safe to run multiple times without duplicating users or scans.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

from werkzeug.security import generate_password_hash

from call_and_password_tools import analyze_call
from db import init_db, normalize_phone_key
from detector import analyze_email, analyze_message, analyze_url
from media_scanner import analyze_qr_payload

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "database" / "safety.db"


def seed_database(db_path: str | Path = DEFAULT_DB_PATH, verbose: bool = True) -> None:
    """Create the demo account & 14 realistic scans if not already present."""
    target = str(db_path)
    init_db(target)

    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", ("demo",)).fetchone()
        if existing:
            uid = int(existing["id"])
            if verbose:
                print(f"Demo user already exists (id = {uid}). Skipping duplicate user creation.")
        else:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cur = conn.execute(
                """
                INSERT INTO users (full_name, username, email, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                ("Demo Student", "demo", "demo@college.edu.in", generate_password_hash("Demo@1234"), now_str),
            )
            conn.commit()
            uid = int(cur.lastrowid)
            if verbose:
                print("Created demo user: username='demo', password='Demo@1234'")

        for item_type, val, note in [
            ("domain", "msbte.org.in", "Official MSBTE portal"),
            ("domain", "college.edu.in", "College email domain"),
        ]:
            conn.execute(
                "INSERT OR IGNORE INTO trusted_items (user_id, item_type, value, note, created_at) VALUES (?, ?, ?, ?, ?)",
                (uid, item_type, val, note, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
        conn.commit()

        existing_rep = int(conn.execute("SELECT COUNT(*) FROM spam_reports").fetchone()[0])
        if existing_rep == 0:
            for ph, cat, note in [
                ("9876543210", "Digital Arrest / Police Scam", "Claimed to be CBI officer demanding fine"),
                ("1409876543", "Bank / KYC / OTP Fraud", "Pressured to install AnyDesk for KYC"),
            ]:
                conn.execute(
                    "INSERT INTO spam_reports (user_id, phone_normalized, category, note, created_at) VALUES (?, ?, ?, ?, ?)",
                    (uid, normalize_phone_key(ph), cat, note, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                )
            conn.commit()

        existing_scans = int(conn.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (uid,)).fetchone()[0])
        if existing_scans > 0:
            if verbose:
                print(f"Demo user already has {existing_scans} scan(s). Skipping re-seed.")
            return

        now = datetime.now()
        entries = [
            (6, "Message", "WhatsApp", "Hi Rahul, are we meeting in the library at 4 PM for project slides?"),
            (5, "URL", "", "https://msbte.org.in/"),
            (5, "Message", "SMS", "Aapka bank khata aaj band ho jayega! Turant KYC update karo aur OTP bhejo: http://sbi-kyc.top/login"),
            (4, "Email", "", ("Dr. Deshmukh <hod@college.edu.in>", "", "Project Submission Schedule", "Hello students, please submit your black book draft by Friday at 10:30 AM.")),
            (4, "QR/UPI", "", "upi://pay?pa=claim-refund99@ybl&pn=Cashback%20Claim&am=15000&tn=Claim%20Refund%20Now"),
            (3, "URL", "", "https://bit.ly/3xDemoOffer"),
            (3, "Message", "SMS", "Congratulations! Claim Rs. 2500 cashback reward before it expires: https://bit.ly/free-gift"),
            (2, "Email", "", ("SBI Security Alert <sbi.security@gmail.com>", "verify@fake-bank.xyz", "URGENT: ACCOUNT SUSPENDED", "Dear Customer, share your password, OTP, CVV at http://onlinesbi-verify.top/login or open invoice.docm and enable macros.")),
            (2, "URL", "", "http://192.168.45.12:8080/bank-login/verify.apk"),
            (1, "QR/UPI", "", "upi://pay?pa=campusbookshop@okicici&pn=Campus%20Book%20Shop&am=350&mc=5942&tn=Project%20Printing"),
            (1, "Message", "WhatsApp", "FINAL NOTICE from CBI! Digital arrest warrant issued. Contact immediately to pay fine!"),
            (0, "URL", "", "https://www.google.com/search?q=cyber+safety+tips"),
            (0, "Message", "SMS", "Tumcha bank khate aaj band honar aahe. Tattkal KYC update kara ani OTP pathva!"),
            (0, "URL", "", "http://google.com@evil-login.xyz/signin"),
            (1, "Call", "", ("+91 9876543210", "CBI Cyber Crime Officer", "Digital arrest warrant issued! Do not disconnect and join video call.")),
            (0, "Call", "", ("1600123456", "Bank Alert", "Automated confirmation of scheduled EMI payment. Thank you.")),
        ]

        for days_ago, kind, channel, data in entries:
            ts = (now - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
            if kind == "Message":
                res = analyze_message(data, channel=channel, use_ml=True)
                preview = f"[{channel}] {data}"
                input_data = {"channel": channel, "message": data}
            elif kind == "URL":
                res = analyze_url(data, trusted_domains={"msbte.org.in", "college.edu.in"})
                preview = data
                input_data = {"url": data}
            elif kind == "Email":
                s, rt, subj, body = data
                res = analyze_email(s, subj, body, rt, trusted_domains={"college.edu.in"})
                preview = f"{s} — {subj}"
                input_data = {"sender": s, "reply_to": rt, "subject": subj, "body": body}
            elif kind == "Call":
                ph, cl, tr = data
                rep_cnt = 1 if normalize_phone_key(ph) == "9876543210" else 0
                res = analyze_call(ph, cl, tr, community_report_count=rep_cnt, community_categories=["Digital Arrest / Police Scam (1)"] if rep_cnt else [])
                preview = f"{ph} — {cl}"
                input_data = {"phone_number": ph, "caller_claim": cl, "transcript": tr}
            else:
                res = analyze_qr_payload(data, trusted_domains={"msbte.org.in"})
                preview = data
                input_data = {"payload": data}

            preview_clean = " ".join(preview.split())
            if len(preview_clean) > 120:
                preview_clean = preview_clean[:117] + "..."

            conn.execute(
                """
                INSERT INTO scans (user_id, scan_type, input_preview, input_data, risk_score, risk_level, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    kind,
                    preview_clean,
                    json.dumps(input_data),
                    int(res["risk_score"]),
                    res["risk_level"],
                    json.dumps(res),
                    ts,
                ),
            )
        conn.commit()
        if verbose:
            print(f"Successfully seeded {len(entries)} sample scans for demo account!")
    finally:
        conn.close()


def seed() -> None:
    seed_database(DEFAULT_DB_PATH, verbose=True)


if __name__ == "__main__":
    seed()
