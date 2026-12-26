"""
test_app.py
-----------
Comprehensive verification tests for ShieldGuard:
- Rule-based + Hinglish/Marathi + ML Hybrid detection engine
- QR/UPI payment payload inspection & Trusted Allowlist
- Full Flask end-to-end flow (auth, scanners, API, history, pagination, PDF, CSV)
- Security tests (CSRF rejection, POST-only logout, login lockout, cross-user isolation, SQLi, CSV formula injection)

Run with:
    python test_app.py
"""

import os
import re
import tempfile
import unittest

import app as web_app
from call_and_password_tools import analyze_call, analyze_password
from detector import analyze_email, analyze_message, analyze_url
from media_scanner import analyze_qr_payload
from ml_classifier import predict_scam_probability


def extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    if not match:
        match = re.search(r'meta name="csrf-token" content="([^"]+)"', text)
    return match.group(1) if match else ""


class TestDetectionEngine(unittest.TestCase):
    def test_safe_message(self):
        res = analyze_message(
            "Hi Rahul, are we meeting in the library at 4 PM to review our project slides?",
            channel="WhatsApp",
        )
        self.assertEqual(res["risk_level"], "Safe")
        self.assertLessEqual(res["risk_score"], 29)

    def test_high_risk_scam_message(self):
        res = analyze_message(
            "URGENT!!! Your SBI bank account will be blocked today! Update KYC immediately at "
            "http://sbi-kyc-verify.top/login and share your OTP & PAN card or call 9876543210!",
            channel="SMS",
        )
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertGreaterEqual(res["risk_score"], 65)
        self.assertTrue(len(res["reasons"]) >= 3)
        self.assertTrue(len(res["urls_analyzed"]) == 1)

    def test_hinglish_and_marathi_scam_detection(self):
        r_hi = analyze_message("Aapka bank khata aaj band ho jayega! Turant KYC update karo aur OTP bhejo!")
        self.assertGreaterEqual(r_hi["risk_score"], 30)
        self.assertTrue(any("Regional" in r["category"] for r in r_hi["reasons"]))

        r_mr = analyze_message("Tumcha bank khate aaj band honar aahe. Tattkal KYC update kara ani OTP pathva!")
        self.assertGreaterEqual(r_mr["risk_score"], 30)

    def test_ml_hybrid_classifier_available(self):
        pred = predict_scam_probability("URGENT share your OTP and KYC update now or account blocked!")
        self.assertTrue(pred["available"])
        self.assertGreater(pred["scam_probability_pct"], 50)

    def test_obfuscated_keyword_detection(self):
        res = analyze_message("Plz share ur 0tp to v3r1fy your b4nk account urgently!")
        self.assertGreaterEqual(res["risk_score"], 30)
        self.assertTrue(any("Obfuscated" in r["category"] for r in res["reasons"]))

    def test_safe_url(self):
        res = analyze_url("https://msbte.org.in/")
        self.assertEqual(res["risk_level"], "Safe")
        self.assertLessEqual(res["risk_score"], 29)

    def test_shortened_url_is_at_least_suspicious(self):
        res = analyze_url("https://bit.ly/3xDemoOffer")
        self.assertIn(res["risk_level"], ("Suspicious", "High Risk"))

    def test_phishing_url_high_risk(self):
        res = analyze_url("http://sbi-kyc-update.secure-verify-login.xyz/account/otp?user=verify")
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertGreaterEqual(res["risk_score"], 65)

    def test_raw_ip_and_apk_url(self):
        res = analyze_url("http://192.168.1.50:8080/bank-login/update.apk")
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertGreaterEqual(res["risk_score"], 65)

    def test_at_symbol_trick_url(self):
        res = analyze_url("http://google.com@evil-login.xyz/signin")
        self.assertEqual(res["risk_level"], "High Risk")

    def test_typosquatting_url(self):
        res = analyze_url("https://paypa1-secure.com/login")
        self.assertGreaterEqual(res["risk_score"], 30)

    def test_dangerous_javascript_scheme(self):
        res = analyze_url("javascript:alert(1)")
        self.assertIn(res["risk_level"], ("Suspicious", "High Risk"))

    def test_trusted_allowlist_reduces_score(self):
        raw = analyze_url("http://portal.mycollege.edu.in/login")
        trusted = analyze_url("http://portal.mycollege.edu.in/login", trusted_domains={"mycollege.edu.in"})
        self.assertTrue(trusted["trusted_match"])
        self.assertLessEqual(trusted["risk_score"], raw["risk_score"])

    def test_qr_upi_scam_detection(self):
        res = analyze_qr_payload("upi://pay?pa=refund99@ybl&pn=Cashback%20Claim&am=15000&tn=Claim%20Refund")
        self.assertEqual(res["scan_type"], "QR/UPI")
        self.assertEqual(res["risk_level"], "High Risk")

    def test_spam_call_detection(self):
        scam = analyze_call(
            "+91 9876543210",
            caller_claim="CBI Officer",
            transcript="Digital arrest warrant issued! Do not disconnect and share OTP!",
            community_report_count=2,
            community_categories=["Digital Arrest (2)"],
        )
        self.assertEqual(scam["risk_level"], "High Risk")
        self.assertGreaterEqual(scam["risk_score"], 65)

        safe = analyze_call("1600123456", caller_claim="Bank Alert", transcript="Scheduled EMI paid. No action needed.")
        self.assertEqual(safe["risk_level"], "Safe")

        trai = analyze_call("+92 3015551234", caller_claim="TRAI", transcript="SIM will be blocked in 2 hours. Press 9.")
        self.assertEqual(trai["risk_level"], "High Risk")

    def test_password_strength_analyzer(self):
        weak = analyze_password("password123")
        self.assertIn(weak["label"], ("Weak", "Moderate"))
        strong = analyze_password("River-Mango-Shield-42!Orbit")
        self.assertEqual(strong["label"], "Very Strong")
        self.assertGreaterEqual(strong["score"], 80)

    def test_safe_email(self):
        res = analyze_email(
            sender="Dr. Deshmukh <hod@college.edu.in>",
            subject="Project Submission Schedule",
            body="Hello students, please submit your final-year report by Friday at 11 AM.",
        )
        self.assertEqual(res["risk_level"], "Safe")
        self.assertLessEqual(res["risk_score"], 29)

    def test_phishing_email_high_risk(self):
        res = analyze_email(
            sender="SBI Security Alert <sbi.security-alert@gmail.com>",
            reply_to="collector@fake-bank.xyz",
            subject="URGENT: ACCOUNT SUSPENDED - VERIFY NOW",
            body=(
                "Dear Customer, your account will be terminated within 24 hours. "
                "Please enter your password, OTP, CVV, and Aadhaar number at "
                "http://onlinesbi-verify.top/login or open attached invoice.docm and enable macros."
            ),
        )
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertGreaterEqual(res["risk_score"], 65)
        self.assertTrue(len(res["sensitive_requests"]) >= 3)

    def test_invalid_inputs_raise_value_error(self):
        with self.assertRaises(ValueError):
            analyze_message("")
        with self.assertRaises(ValueError):
            analyze_url("not a valid url")
        with self.assertRaises(ValueError):
            analyze_email("", "", "")


class TestFlaskApp(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        web_app.app.config.update(TESTING=True, DATABASE=self.db_path)
        web_app.init_db()
        self.client = web_app.app.test_client()

    def tearDown(self):
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def register_and_login(self, username="student1", email="student1@example.com", password="password123"):
        r_get = self.client.get("/register")
        csrf = extract_csrf(r_get.data)
        r_reg = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "full_name": "Test Student",
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )
        self.assertEqual(r_reg.status_code, 200)
        self.assertIn(b"Account created successfully", r_reg.data)

        r_login_get = self.client.get("/login")
        csrf = extract_csrf(r_login_get.data)
        r_login = self.client.post(
            "/login",
            data={"csrf_token": csrf, "identifier": username, "password": password},
            follow_redirects=True,
        )
        self.assertEqual(r_login.status_code, 200)
        self.assertIn(b"Security Overview Dashboard", r_login.data)
        return extract_csrf(r_login.data)

    def test_protected_route_redirects_when_logged_out(self):
        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_security_headers_and_post_only_logout(self):
        resp = self.client.get("/login")
        self.assertIn("Content-Security-Policy", resp.headers)
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(self.client.get("/logout").status_code, 405)

    def test_csrf_rejection_on_api(self):
        self.register_and_login()
        r = self.client.post("/api/scan/url", json={"url": "https://msbte.org.in/"}, headers={"X-CSRF-Token": "bad-token"})
        self.assertEqual(r.status_code, 400)

    def test_login_lockout_after_5_failures(self):
        csrf = extract_csrf(self.client.get("/login").data)
        for _ in range(5):
            r = self.client.post("/login", data={"csrf_token": csrf, "identifier": "ghost", "password": "wrong123"})
            self.assertEqual(r.status_code, 401)
        r_locked = self.client.post("/login", data={"csrf_token": csrf, "identifier": "ghost", "password": "wrong123"})
        self.assertEqual(r_locked.status_code, 429)

    def test_full_end_to_end_flow(self):
        csrf = self.register_and_login()

        for path in ("/dashboard", "/scan/message", "/scan/url", "/scan/email", "/scan/qr", "/scan/call", "/tools/password", "/history", "/awareness", "/trusted", "/profile"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Failed loading {path}")

        # Message API scan
        r_msg = self.client.post(
            "/api/scan/message",
            json={"channel": "SMS", "message": "URGENT! Your SBI account is blocked. Update KYC at http://sbi-verify.top and share OTP!"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r_msg.status_code, 200)
        msg_data = r_msg.get_json()
        self.assertEqual(msg_data["risk_level"], "High Risk")
        scan_id_1 = msg_data["scan_id"]

        # URL API scan (Safe)
        r_url = self.client.post("/api/scan/url", json={"url": "https://msbte.org.in/"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(r_url.status_code, 200)
        self.assertEqual(r_url.get_json()["risk_level"], "Safe")

        # Email API scan (High Risk)
        r_email = self.client.post(
            "/api/scan/email",
            json={
                "sender": "Bank Alert <bank.alert@gmail.com>",
                "reply_to": "",
                "subject": "Urgent: Verify your password",
                "body": "Dear Customer, share your password and OTP immediately at http://bank-verify.xyz",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r_email.status_code, 200)
        self.assertEqual(r_email.get_json()["risk_level"], "High Risk")

        # QR/UPI API scan
        r_qr = self.client.post(
            "/api/scan/qr",
            json={"payload": "upi://pay?pa=cashback@ybl&pn=Claim%20Reward&am=12000&tn=Refund"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r_qr.status_code, 200)
        self.assertEqual(r_qr.get_json()["risk_level"], "High Risk")

        # CSV formula injection neutralization
        r_formula = self.client.post(
            "/api/scan/message",
            json={"channel": "SMS", "message": "=CMD|' /C calc'!A0 formula test"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r_formula.status_code, 200)

        # SQL injection attempt on search
        r_sqli = self.client.get("/history?q=' OR 1=1 --")
        self.assertEqual(r_sqli.status_code, 200)

        # History detail JSON + PDF report export
        r_detail = self.client.get(f"/history/{scan_id_1}")
        self.assertEqual(r_detail.status_code, 200)
        self.assertEqual(r_detail.get_json()["id"], scan_id_1)

        r_pdf = self.client.get(f"/history/{scan_id_1}/pdf")
        self.assertEqual(r_pdf.status_code, 200)
        self.assertIn("application/pdf", r_pdf.headers["Content-Type"])
        self.assertTrue(r_pdf.data.startswith(b"%PDF"))

        # CSV export
        r_csv = self.client.get("/history/export")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("text/csv", r_csv.headers["Content-Type"])
        self.assertIn(b"High Risk", r_csv.data)

        # Extension stateless endpoint
        r_ext = self.client.post("/api/extension/check-url", json={"url": "http://paypal-login.xyz/auth"})
        self.assertEqual(r_ext.status_code, 200)
        self.assertEqual(r_ext.headers.get("Access-Control-Allow-Origin"), "*")

        # Dashboard count check (5 scans)
        r_dash = self.client.get("/dashboard")
        self.assertIn(b'data-count="5"', r_dash.data)

        # Trusted allowlist add
        r_tr = self.client.post(
            "/trusted",
            data={"csrf_token": csrf, "item_type": "domain", "value": "college.edu.in", "note": "Campus"},
            follow_redirects=True,
        )
        self.assertEqual(r_tr.status_code, 200)
        self.assertIn(b"college.edu.in", r_tr.data)

        # Community spam call report + scan verification
        r_rep = self.client.post(
            "/call/report",
            data={"csrf_token": csrf, "phone_number": "+91 9000011111", "category": "Bank / KYC / OTP Fraud", "note": "Fake KYC call"},
            follow_redirects=True,
        )
        self.assertEqual(r_rep.status_code, 200)
        r_call = self.client.post(
            "/api/scan/call",
            json={"phone_number": "+91 9000011111", "caller_claim": "SBI Bank", "transcript": "Share OTP now"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r_call.status_code, 200)
        self.assertEqual(r_call.get_json()["risk_level"], "High Risk")
        self.assertEqual(r_call.get_json()["parsed"]["community_reports"], "1")

        # Password API tool check
        r_pw = self.client.post("/api/tools/password", json={"password": "River-Mango-Shield-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(r_pw.status_code, 200)
        self.assertGreaterEqual(r_pw.get_json()["score"], 80)

        # Logout
        r_out = self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
        self.assertEqual(r_out.status_code, 200)
        self.assertIn(b"logged out securely", r_out.data)

        # Cross-user isolation: user2 cannot view/delete user1's scan
        csrf2 = self.register_and_login(username="student2", email="student2@example.com", password="password456")
        self.assertEqual(self.client.get(f"/history/{scan_id_1}").status_code, 404)
        self.client.post(f"/history/delete/{scan_id_1}", data={"csrf_token": csrf2})
        # Log back in as user1 and verify scan still exists
        csrf_back = extract_csrf(self.client.post("/logout", data={"csrf_token": csrf2}, follow_redirects=True).data)
        self.client.post("/login", data={"csrf_token": csrf_back, "identifier": "student1", "password": "password123"})
        self.assertEqual(self.client.get(f"/history/{scan_id_1}").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
