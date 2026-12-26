"""
blueprints/scanners.py
----------------------
Dashboard, Message/URL/Email/QR scanners, JSON API endpoints, Awareness hub,
and stateless Chrome/Edge Extension URL check endpoint.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import json

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, url_for

from call_and_password_tools import analyze_call, analyze_password
from db import get_db, get_spam_report_summary, get_trusted_sets, normalize_phone_key, save_scan
from detector import analyze_email, analyze_message, analyze_url
from media_scanner import (
    analyze_qr_payload,
    check_threat_intel,
    expand_short_url,
    extract_from_image_bytes,
    get_media_capabilities,
)
from ml_classifier import get_model_and_metrics
from security import login_required, verify_csrf

scanners_bp = Blueprint("scanners", __name__)

SAMPLE_MESSAGES = [
    {
        "label": "Safe College Message",
        "kind": "safe",
        "channel": "WhatsApp",
        "text": "Hi Rahul, are we meeting in the computer lab at 3:30 PM today to finalize our MSBTE final-year project report and PPT?",
    },
    {
        "label": "Hinglish Bank KYC Scam",
        "kind": "high-risk",
        "channel": "SMS",
        "text": "Aapka bank khata aaj band ho jayega! Turant KYC update karo aur OTP bhejo warna account block ho jayega: http://sbi-kyc-verify.top/login",
    },
    {
        "label": "Suspicious Cashback Offer",
        "kind": "suspicious",
        "channel": "SMS",
        "text": "Congratulations! You have received a special cashback reward worth Rs. 2500. Click the link below today to claim before it expires: https://bit.ly/3xDemoOffer",
    },
    {
        "label": "Digital Arrest Threat",
        "kind": "high-risk",
        "channel": "WhatsApp",
        "text": "FINAL NOTICE from CBI & Customs. Your parcel contains illegal items linked to money laundering. Digital arrest warrant issued! Contact on WhatsApp immediately to pay fine and avoid legal action.",
    },
]

SAMPLE_URLS = [
    {"label": "Safe Official Website", "kind": "safe", "url": "https://msbte.org.in/"},
    {"label": "Safe Search Engine", "kind": "safe", "url": "https://www.google.com/search?q=cyber+safety+tips"},
    {"label": "Suspicious Shortened Link", "kind": "suspicious", "url": "https://bit.ly/free-student-reward"},
    {"label": "High-Risk Phishing URL", "kind": "high-risk", "url": "http://sbi-kyc-update.secure-verify-login.xyz/account/otp?user=verify"},
    {"label": "Raw IP Login Trap", "kind": "high-risk", "url": "http://192.168.45.12:8080/bank-login/verify.apk"},
]

SAMPLE_EMAILS = [
    {
        "label": "Safe Faculty Email",
        "kind": "safe",
        "sender": "Dr. Deshmukh <hod.comp@college.edu.in>",
        "reply_to": "",
        "subject": "Final-Year Project Submission Schedule",
        "body": "Hello students,\n\nPlease bring your project black book draft and working laptop demo to Seminar Hall 2 this Friday at 10:30 AM.\n\nRegards,\nDepartment of Computer Engineering",
    },
    {
        "label": "Suspicious Prize Email",
        "kind": "suspicious",
        "sender": "Rewards Desk <offers-team@festival-rewards-club.com>",
        "reply_to": "",
        "subject": "Special festival gift voucher waiting for you",
        "body": "Dear Customer,\n\nYou have been selected for a limited-time festival gift voucher worth Rs. 5000. Visit https://bit.ly/claim-gift-now within 24 hours.\n\nThanks,\nRewards Team",
    },
    {
        "label": "High-Risk Bank Phishing",
        "kind": "high-risk",
        "sender": "SBI Security Alert <sbi.security-alert@gmail.com>",
        "reply_to": "verify-desk@account-help.xyz",
        "subject": "URGENT: ACCOUNT SUSPENDED - VERIFY NOW",
        "body": "Dear Customer,\n\nYour account will be terminated within 24 hours unless you verify immediately.\n\nPlease submit your Password, OTP, CVV, Card Number, and Aadhaar number at http://onlinesbi-verify.login-update.top/secure or open invoice.docm and enable macros.\n\nSecurity Team",
    },
]

SAMPLE_QR_PAYLOADS = [
    {
        "label": "Fake Cashback UPI QR",
        "kind": "high-risk",
        "payload": "upi://pay?pa=claim-refund99@ybl&pn=Cashback%20Reward%20Claim&am=15000&tn=Claim%20Refund%20Now",
    },
    {
        "label": "Normal Merchant UPI QR",
        "kind": "suspicious",
        "payload": "upi://pay?pa=campusbookshop@okicici&pn=Campus%20Book%20Shop&am=350&mc=5942&tn=Project%20Printing",
    },
    {
        "label": "Phishing URL in QR",
        "kind": "high-risk",
        "payload": "http://sbi-kyc-update.secure-verify-login.xyz/account/otp",
    },
]


SAMPLE_CALLS = [
    {
        "label": "Digital Arrest / CBI Scam",
        "kind": "high-risk",
        "phone": "+91 9876543210",
        "claim": "CBI Cyber Crime Officer",
        "transcript": "Your Aadhaar is linked to money laundering and a parcel seized by customs. Digital arrest warrant issued! Do not disconnect and join video call immediately to pay fine.",
    },
    {
        "label": "TRAI SIM Block Call",
        "kind": "high-risk",
        "phone": "+92 3015551234",
        "claim": "TRAI Telecom Department",
        "transcript": "Your SIM card will be blocked in 2 hours due to illegal activity. Press 9 immediately or share OTP to verify KYC.",
    },
    {
        "label": "Hinglish Bank KYC Call",
        "kind": "high-risk",
        "phone": "1409876543",
        "claim": "SBI Bank Manager",
        "transcript": "Aapka khata band ho jayega! Turant AnyDesk app install karo aur OTP bhejo warna card block ho jayega.",
    },
    {
        "label": "Official Bank Alert (160x)",
        "kind": "safe",
        "phone": "1600123456",
        "claim": "Bank Transaction Confirmation",
        "transcript": "Automated notice confirming your scheduled EMI payment. Thank you.",
    },
]


@scanners_bp.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    uid = g.user["id"]

    stats_row = db.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN risk_level = 'Safe' THEN 1 ELSE 0 END), 0) AS safe_count,
            COALESCE(SUM(CASE WHEN risk_level = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count,
            COALESCE(SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_count,
            COALESCE(AVG(risk_score), 0) AS avg_score
        FROM scans WHERE user_id = ?
        """,
        (uid,),
    ).fetchone()

    stats = {
        "total": int(stats_row["total"]),
        "safe": int(stats_row["safe_count"]),
        "suspicious": int(stats_row["suspicious_count"]),
        "high_risk": int(stats_row["high_risk_count"]),
        "avg_score": round(float(stats_row["avg_score"]), 1),
    }

    type_rows = db.execute(
        "SELECT scan_type, COUNT(*) AS cnt FROM scans WHERE user_id = ? GROUP BY scan_type",
        (uid,),
    ).fetchall()
    type_counts = {"Message": 0, "URL": 0, "Email": 0, "QR/UPI": 0, "Call": 0}
    for row in type_rows:
        if row["scan_type"] in type_counts:
            type_counts[row["scan_type"]] = int(row["cnt"])

    today = datetime.now().date()
    days = [(today - timedelta(days=offset)) for offset in range(6, -1, -1)]
    day_keys = [d.strftime("%Y-%m-%d") for d in days]
    day_labels = [d.strftime("%d %b") for d in days]

    trend_rows = db.execute(
        """
        SELECT SUBSTR(created_at, 1, 10) AS day_str, COUNT(*) AS cnt,
               SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_cnt
        FROM scans
        WHERE user_id = ? AND SUBSTR(created_at, 1, 10) >= ?
        GROUP BY day_str
        """,
        (uid, day_keys[0]),
    ).fetchall()
    total_by_day = {k: 0 for k in day_keys}
    high_by_day = {k: 0 for k in day_keys}
    for row in trend_rows:
        d = row["day_str"]
        if d in total_by_day:
            total_by_day[d] = int(row["cnt"])
            high_by_day[d] = int(row["high_cnt"] or 0)

    chart_data = {
        "risk_distribution": {
            "labels": ["Safe", "Suspicious", "High Risk"],
            "values": [stats["safe"], stats["suspicious"], stats["high_risk"]],
        },
        "by_type": {
            "labels": ["Messages", "URLs", "Emails", "QR/UPI", "Calls"],
            "values": [type_counts["Message"], type_counts["URL"], type_counts["Email"], type_counts["QR/UPI"], type_counts["Call"]],
        },
        "trend": {
            "labels": day_labels,
            "total": [total_by_day[k] for k in day_keys],
            "high_risk": [high_by_day[k] for k in day_keys],
        },
    }

    recent_scans = db.execute(
        """
        SELECT id, scan_type, input_preview, risk_score, risk_level, created_at
        FROM scans WHERE user_id = ?
        ORDER BY created_at DESC, id DESC LIMIT 8
        """,
        (uid,),
    ).fetchall()

    _, ml_metrics = get_model_and_metrics()
    trusted_cnt = int(db.execute("SELECT COUNT(*) FROM trusted_items WHERE user_id = ?", (uid,)).fetchone()[0])
    # Personal Cyber Safety Score (gamified awareness metric)
    channels_used = sum(1 for v in type_counts.values() if v > 0)
    safety_score = min(100, 40 + min(25, stats["total"] * 2) + channels_used * 5 + min(10, trusted_cnt * 5))
    safety_badge = (
        "Cyber Guardian" if safety_score >= 85
        else "Scam Spotter" if safety_score >= 65
        else "Vigilant Starter"
    )

    return render_template(
        "dashboard.html",
        active_page="dashboard",
        stats=stats,
        type_counts=type_counts,
        chart_data=chart_data,
        recent_scans=recent_scans,
        ml_metrics=ml_metrics,
        safety_profile={"score": safety_score, "badge": safety_badge, "channels_used": channels_used, "trusted_cnt": trusted_cnt},
    )


@scanners_bp.route("/scan/message", methods=["GET", "POST"])
@login_required
def scan_message():
    result = None
    message_text = ""
    channel = "SMS"

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token. Please refresh and try again.", "danger")
            return redirect(url_for("scanners.scan_message"))

        message_text = request.form.get("message", "")
        channel = request.form.get("channel", "SMS").strip() or "SMS"
        if channel not in ("SMS", "WhatsApp", "Social Media", "Other"):
            channel = "SMS"
        try:
            result = analyze_message(message_text, channel=channel, use_ml=True)
            scan_id = save_scan(
                g.user["id"],
                "Message",
                f"[{channel}] {message_text}",
                {"channel": channel, "message": message_text},
                result,
            )
            result["scan_id"] = scan_id
            flash(f"Message scan completed — Risk Level: {result['risk_level']} ({result['risk_score']}/100).", "info")
        except ValueError as exc:
            flash(str(exc), "danger")

    _, ml_metrics = get_model_and_metrics()
    return render_template(
        "message_scanner.html",
        active_page="message",
        result=result,
        message_text=message_text,
        channel=channel,
        samples=SAMPLE_MESSAGES,
        ml_metrics=ml_metrics,
    )


@scanners_bp.route("/scan/url", methods=["GET", "POST"])
@login_required
def scan_url():
    result = None
    url_input = ""

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token. Please refresh and try again.", "danger")
            return redirect(url_for("scanners.scan_url"))

        url_input = request.form.get("url", "").strip()
        check_online = request.form.get("check_online") == "1"
        trusted_domains, _ = get_trusted_sets(g.user["id"])

        try:
            result = _run_url_analysis(url_input, trusted_domains, check_online)
            scan_id = save_scan(
                g.user["id"],
                "URL",
                url_input,
                {"url": url_input, "check_online": check_online},
                result,
            )
            result["scan_id"] = scan_id
            flash(f"URL scan completed — Risk Level: {result['risk_level']} ({result['risk_score']}/100).", "info")
        except ValueError as exc:
            flash(str(exc), "danger")

    return render_template(
        "url_scanner.html",
        active_page="url",
        result=result,
        url_input=url_input,
        samples=SAMPLE_URLS,
    )


def _run_url_analysis(url_input: str, trusted_domains: set[str], check_online: bool) -> dict:
    result = analyze_url(url_input, trusted_domains=trusted_domains)
    if check_online:
        exp = expand_short_url(url_input)
        result["expansion"] = exp
        if exp.get("expanded") and exp.get("final_url"):
            final_res = analyze_url(exp["final_url"], trusted_domains=trusted_domains)
            result["expanded_url_analysis"] = {
                "final_url": exp["final_url"],
                "risk_score": final_res["risk_score"],
                "risk_level": final_res["risk_level"],
                "flags": final_res["flags"][:5],
            }
        intel = check_threat_intel(exp.get("final_url") or url_input)
        result["threat_intel"] = intel
        if intel.get("flagged"):
            result["risk_score"] = min(100, max(85, result["risk_score"] + 40))
            result["risk_level"] = "High Risk"
            result["risk_color"] = "high-risk"
            result["reasons"].insert(
                0,
                {
                    "category": "Threat Intelligence Flag",
                    "detail": intel["detail"],
                    "points": 40,
                    "severity": "danger",
                },
            )
    return result


@scanners_bp.route("/scan/email", methods=["GET", "POST"])
@login_required
def scan_email():
    result = None
    form_data = {"sender": "", "reply_to": "", "subject": "", "body": ""}

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token. Please refresh and try again.", "danger")
            return redirect(url_for("scanners.scan_email"))

        sender = request.form.get("sender", "").strip()
        reply_to = request.form.get("reply_to", "").strip()
        subject = request.form.get("subject", "").strip()
        body = request.form.get("body", "").strip()
        form_data = {"sender": sender, "reply_to": reply_to, "subject": subject, "body": body}
        trusted_domains, trusted_emails = get_trusted_sets(g.user["id"])

        try:
            result = analyze_email(
                sender=sender,
                subject=subject,
                body=body,
                reply_to=reply_to,
                trusted_domains=trusted_domains,
                trusted_emails=trusted_emails,
            )
            preview = subject if subject else body
            if sender:
                preview = f"{sender} — {preview}"
            scan_id = save_scan(g.user["id"], "Email", preview, form_data, result)
            result["scan_id"] = scan_id
            flash(f"Email scan completed — Risk Level: {result['risk_level']} ({result['risk_score']}/100).", "info")
        except ValueError as exc:
            flash(str(exc), "danger")

    return render_template(
        "email_scanner.html",
        active_page="email",
        result=result,
        form_data=form_data,
        samples=SAMPLE_EMAILS,
    )


@scanners_bp.route("/scan/qr", methods=["GET", "POST"])
@login_required
def scan_qr():
    result = None
    payload_input = ""
    media_info = None
    caps = get_media_capabilities()

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token. Please refresh and try again.", "danger")
            return redirect(url_for("scanners.scan_qr"))

        payload_input = request.form.get("payload", "").strip()
        uploaded = request.files.get("image")
        trusted_domains, _ = get_trusted_sets(g.user["id"])

        try:
            if uploaded and uploaded.filename:
                raw_bytes = uploaded.read()
                if len(raw_bytes) > 1 * 1024 * 1024:
                    raise ValueError("Image size must be under 1 MB.")
                media_info = extract_from_image_bytes(raw_bytes, filename=uploaded.filename)
                if not payload_input:
                    if media_info["qr_texts"]:
                        payload_input = media_info["qr_texts"][0]
                    elif media_info["ocr_text"]:
                        payload_input = media_info["ocr_text"]
                    else:
                        for w in media_info["warnings"]:
                            flash(w, "warning")

            if payload_input:
                result = analyze_qr_payload(payload_input, trusted_domains=trusted_domains)
                if media_info:
                    result["media_info"] = media_info
                scan_id = save_scan(
                    g.user["id"],
                    "QR/UPI",
                    payload_input,
                    {"payload": payload_input},
                    result,
                )
                result["scan_id"] = scan_id
                flash(f"QR/UPI scan completed — Risk Level: {result['risk_level']} ({result['risk_score']}/100).", "info")
            elif not media_info:
                flash("Please paste a QR/UPI payload or upload an image.", "danger")
        except ValueError as exc:
            flash(str(exc), "danger")

    return render_template(
        "qr_scanner.html",
        active_page="qr",
        result=result,
        payload_input=payload_input,
        samples=SAMPLE_QR_PAYLOADS,
        media_caps=caps,
        media_info=media_info,
    )


# ---------------------------------------------------------------------------
# JSON API Endpoints
# ---------------------------------------------------------------------------

@scanners_bp.route("/api/scan/message", methods=["POST"])
@login_required
def api_scan_message():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", ""))
    channel = str(payload.get("channel", "SMS")).strip() or "SMS"
    if channel not in ("SMS", "WhatsApp", "Social Media", "Other"):
        channel = "SMS"
    try:
        result = analyze_message(message, channel=channel, use_ml=True)
        scan_id = save_scan(g.user["id"], "Message", f"[{channel}] {message}", {"channel": channel, "message": message}, result)
        result["scan_id"] = scan_id
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/api/scan/url", methods=["POST"])
@login_required
def api_scan_url():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    url_input = str(payload.get("url", "")).strip()
    check_online = bool(payload.get("check_online"))
    trusted_domains, _ = get_trusted_sets(g.user["id"])
    try:
        result = _run_url_analysis(url_input, trusted_domains, check_online)
        scan_id = save_scan(g.user["id"], "URL", url_input, {"url": url_input, "check_online": check_online}, result)
        result["scan_id"] = scan_id
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/api/scan/email", methods=["POST"])
@login_required
def api_scan_email():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    sender = str(payload.get("sender", "")).strip()
    reply_to = str(payload.get("reply_to", "")).strip()
    subject = str(payload.get("subject", "")).strip()
    body = str(payload.get("body", "")).strip()
    trusted_domains, trusted_emails = get_trusted_sets(g.user["id"])
    try:
        result = analyze_email(
            sender=sender,
            subject=subject,
            body=body,
            reply_to=reply_to,
            trusted_domains=trusted_domains,
            trusted_emails=trusted_emails,
        )
        preview = subject if subject else body
        if sender:
            preview = f"{sender} — {preview}"
        scan_id = save_scan(
            g.user["id"],
            "Email",
            preview,
            {"sender": sender, "reply_to": reply_to, "subject": subject, "body": body},
            result,
        )
        result["scan_id"] = scan_id
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/api/scan/qr", methods=["POST"])
@login_required
def api_scan_qr():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    raw = str(payload.get("payload", "")).strip()
    trusted_domains, _ = get_trusted_sets(g.user["id"])
    try:
        result = analyze_qr_payload(raw, trusted_domains=trusted_domains)
        scan_id = save_scan(g.user["id"], "QR/UPI", raw, {"payload": raw}, result)
        result["scan_id"] = scan_id
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/api/extension/check-url", methods=["POST", "OPTIONS"])
def api_extension_check_url():
    """
    Read-only stateless URL heuristic endpoint for the local Chrome/Edge MV3 Extension.
    No cookies, no DB writes, no session access.
    """
    if request.method == "OPTIONS":
        resp = jsonify({"ok": True})
    else:
        payload = request.get_json(silent=True) or {}
        url_input = str(payload.get("url", "")).strip()
        try:
            result = analyze_url(url_input)
            resp = jsonify(
                {
                    "url": result["url"],
                    "risk_score": result["risk_score"],
                    "risk_level": result["risk_level"],
                    "risk_color": result["risk_color"],
                    "flags": result["flags"][:5],
                }
            )
        except ValueError as exc:
            resp = jsonify({"error": str(exc)}), 400
            resp_obj = resp[0]
            resp_obj.headers["Access-Control-Allow-Origin"] = "*"
            resp_obj.headers["Access-Control-Allow-Headers"] = "Content-Type"
            resp_obj.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            return resp_obj, 400

    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    return resp


@scanners_bp.route("/scan/call", methods=["GET", "POST"])
@login_required
def scan_call():
    result = None
    form_data = {"phone_number": "", "caller_claim": "", "transcript": ""}

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token. Please refresh and try again.", "danger")
            return redirect(url_for("scanners.scan_call"))

        phone = request.form.get("phone_number", "").strip()
        claim = request.form.get("caller_claim", "").strip()
        transcript = request.form.get("transcript", "").strip()
        form_data = {"phone_number": phone, "caller_claim": claim, "transcript": transcript}

        try:
            rep = get_spam_report_summary(phone)
            result = analyze_call(
                phone_number=phone,
                caller_claim=claim,
                transcript=transcript,
                community_report_count=rep["count"],
                community_categories=rep["categories"],
            )
            preview = f"{phone or 'Unknown'} — {claim or transcript or 'Spam call check'}"
            scan_id = save_scan(g.user["id"], "Call", preview, form_data, result)
            result["scan_id"] = scan_id
            flash(f"Call check completed — Risk Level: {result['risk_level']} ({result['risk_score']}/100).", "info")
        except ValueError as exc:
            flash(str(exc), "danger")

    recent_reports = get_db().execute(
        """
        SELECT phone_normalized, COUNT(*) AS reports, MAX(category) AS top_category, MAX(created_at) AS last_seen
        FROM spam_reports
        GROUP BY phone_normalized
        ORDER BY reports DESC, last_seen DESC
        LIMIT 8
        """
    ).fetchall()

    return render_template(
        "call_scanner.html",
        active_page="call",
        result=result,
        form_data=form_data,
        samples=SAMPLE_CALLS,
        recent_reports=recent_reports,
    )


@scanners_bp.route("/call/report", methods=["POST"])
@login_required
def report_spam_call():
    if not verify_csrf():
        flash("Invalid or expired session token.", "danger")
        return redirect(url_for("scanners.scan_call"))

    phone = request.form.get("phone_number", "").strip()
    category = request.form.get("category", "Scam / Fraud").strip()[:40]
    note = request.form.get("note", "").strip()[:140]
    norm = normalize_phone_key(phone)

    if len(norm) < 7:
        flash("Please enter a valid phone number (at least 7 digits) to report.", "danger")
        return redirect(url_for("scanners.scan_call"))

    db = get_db()
    db.execute(
        "INSERT INTO spam_reports (user_id, phone_normalized, category, note, created_at) VALUES (?, ?, ?, ?, ?)",
        (g.user["id"], norm, category, note, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    db.commit()
    flash(f"Reported number '{norm}' to the local community spam database. Thank you!", "success")
    return redirect(url_for("scanners.scan_call"))


@scanners_bp.route("/api/scan/call", methods=["POST"])
@login_required
def api_scan_call():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    phone = str(payload.get("phone_number", "")).strip()
    claim = str(payload.get("caller_claim", "")).strip()
    transcript = str(payload.get("transcript", "")).strip()
    try:
        rep = get_spam_report_summary(phone)
        result = analyze_call(
            phone_number=phone,
            caller_claim=claim,
            transcript=transcript,
            community_report_count=rep["count"],
            community_categories=rep["categories"],
        )
        preview = f"{phone or 'Unknown'} — {claim or transcript or 'Spam call check'}"
        scan_id = save_scan(
            g.user["id"],
            "Call",
            preview,
            {"phone_number": phone, "caller_claim": claim, "transcript": transcript},
            result,
        )
        result["scan_id"] = scan_id
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/tools/password", methods=["GET", "POST"])
@login_required
def password_tool():
    result = None
    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid or expired session token.", "danger")
            return redirect(url_for("scanners.password_tool"))
        pw = request.form.get("password", "")
        try:
            result = analyze_password(pw)
        except ValueError as exc:
            flash(str(exc), "danger")
    return render_template("password_tool.html", active_page="password", result=result)


@scanners_bp.route("/api/tools/password", methods=["POST"])
@login_required
def api_password_tool():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 400
    payload = request.get_json(silent=True) or {}
    try:
        return jsonify(analyze_password(str(payload.get("password", "")))), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/awareness")
@login_required
def awareness():
    _, ml_metrics = get_model_and_metrics()
    # Aggregate live top threat categories across user's scans
    rows = get_db().execute(
        "SELECT result_json FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 100",
        (g.user["id"],),
    ).fetchall()
    flag_counts: dict[str, int] = {}
    for row in rows:
        try:
            data = json.loads(row["result_json"])
            for fl in data.get("flags", []):
                flag_counts[fl] = flag_counts.get(fl, 0) + 1
        except Exception:
            pass
    top_threats = sorted(flag_counts.items(), key=lambda x: x[1], reverse=True)[:6]
    return render_template("awareness.html", active_page="awareness", ml_metrics=ml_metrics, top_threats=top_threats)
