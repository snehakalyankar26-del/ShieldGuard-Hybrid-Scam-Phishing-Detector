"""
seed_demo.py
------------
Populates a ready-to-present demo account in database/safety.db with realistic
scans across the last 7 days (Message, URL, Email, QR/UPI) and trusted entries
so dashboard KPIs and charts look rich during classroom demos or MSBTE viva.

Demo credentials:
    Username: demo
    Password: Demo@1234

Run with:
    python seed_demo.py
"""

from __future__ import annotations

from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

from app import app, init_db
from db import get_db, save_scan
from detector import analyze_email, analyze_message, analyze_url
from media_scanner import analyze_qr_payload


def seed() -> None:
    init_db()
    with app.app_context():
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE username = ?", ("demo",)).fetchone()
        if existing:
            uid = int(existing["id"])
            print("Demo user already exists (id =", uid, "). Skipping duplicate user creation.")
        else:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cur = db.execute(
                """
                INSERT INTO users (full_name, username, email, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                ("Demo Student", "demo", "demo@college.edu.in", generate_password_hash("Demo@1234"), now_str),
            )
            db.commit()
            uid = int(cur.lastrowid)
            print("Created demo user: username='demo', password='Demo@1234'")

        # Ensure allowlist samples exist
        for item_type, val, note in [
            ("domain", "msbte.org.in", "Official MSBTE portal"),
            ("domain", "college.edu.in", "College email domain"),
        ]:
            db.execute(
                "INSERT OR IGNORE INTO trusted_items (user_id, item_type, value, note, created_at) VALUES (?, ?, ?, ?, ?)",
                (uid, item_type, val, note, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
        db.commit()

        existing_scans = int(db.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (uid,)).fetchone()[0])
        if existing_scans > 0:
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
        ]

        for days_ago, kind, channel, data in entries:
            ts = (now - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
            if kind == "Message":
                res = analyze_message(data, channel=channel, use_ml=True)
                save_scan(uid, "Message", f"[{channel}] {data}", {"channel": channel, "message": data}, res, created_at=ts)
            elif kind == "URL":
                res = analyze_url(data, trusted_domains={"msbte.org.in", "college.edu.in"})
                save_scan(uid, "URL", data, {"url": data}, res, created_at=ts)
            elif kind == "Email":
                s, rt, subj, body = data
                res = analyze_email(s, subj, body, rt, trusted_domains={"college.edu.in"})
                save_scan(uid, "Email", f"{s} — {subj}", {"sender": s, "reply_to": rt, "subject": subj, "body": body}, res, created_at=ts)
            elif kind == "QR/UPI":
                res = analyze_qr_payload(data, trusted_domains={"msbte.org.in"})
                save_scan(uid, "QR/UPI", data, {"payload": data}, res, created_at=ts)

        print(f"Successfully seeded {len(entries)} sample scans for demo account!")


if __name__ == "__main__":
    seed()
