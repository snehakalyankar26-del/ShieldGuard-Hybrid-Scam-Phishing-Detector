"""
call_and_password_tools.py
--------------------------
Additional cybersecurity utilities for ShieldGuard:
1. analyze_call(phone_number, caller_claim, transcript, community_reports=0)
   - Detects Indian telemarketing (140), official service (160), suspicious international/VoIP,
     repeating/sequential fake numbers, authority-vs-mobile mismatch, and known fraud call scripts
     (Digital Arrest, TRAI SIM block, FedEx/Customs parcel, Bank KYC, Hinglish/Marathi scripts).
2. analyze_password(password)
   - 100% local entropy, strength rating, crack-time estimate, and weakness checks
     (NEVER stores or logs the password!).
"""

from __future__ import annotations

import math
import re
from typing import Any

from detector import DISCLAIMER_TEXT, get_risk_color, get_risk_level

# Known high-risk Indian scam call script patterns (English + Hinglish + Marathi)
CALL_SCRIPT_RULES = [
    {
        "category": "Digital Arrest / Fake Police / CBI Script",
        "weight": 34,
        "severity": "danger",
        "reason": "Impersonates police, CBI, ED, or court threatening 'digital arrest' over phone/video call.",
        "patterns": [
            r"\bdigital\s+arrest\b", r"\barrest\s+warrant\b", r"\bcbi\b",
            r"\bed\s+office\b", r"\bpolice\s+(station|case|verification)\b",
            r"\bmoney\s+laundering\b", r"\bnarcotics?\b", r"\bcourt\s+notice\b",
            r"\bdigital\s+giraftari\b", r"\bgiraftar\b", r"\bsupreme\s+court\b",
            r"\bpolice\s+karvai\b",
        ],
    },
    {
        "category": "TRAI / SIM Disconnection Lure",
        "weight": 28,
        "severity": "danger",
        "reason": "Fake telecom warning claiming your mobile number or SIM will be blocked in 2 hours.",
        "patterns": [
            r"\btrai\b", r"\bsim\s+(will\s+be\s+)?(blocked|deactivated|disconnected|suspended)\b",
            r"\bnumber\s+will\s+be\s+(blocked|disconnected)\b",
            r"\bpress\s+9\b", r"\bpress\s+1\s+to\s+talk\b",
            r"\bsim\s+band\s+ho\b", r"\bsim\s+block\b",
        ],
    },
    {
        "category": "Courier / FedEx / Customs Parcel Scam",
        "weight": 30,
        "severity": "danger",
        "reason": "Claims a parcel in your name contains illegal items/drugs held by customs.",
        "patterns": [
            r"\bfedex\b", r"\bdhl\b", r"\bcustoms?\b",
            r"\bparcel\s+(seized|held|contains|illegal|drugs?)\b",
            r"\billegal\s+(items?|drugs?|passport)\b", r"\bpackage\s+held\b",
        ],
    },
    {
        "category": "Bank / KYC / OTP Theft Call",
        "weight": 32,
        "severity": "danger",
        "reason": "Asks for OTP, CVV, PIN, or urgent KYC verification over an incoming phone call.",
        "patterns": [
            r"\botp\b", r"\bcvv\b", r"\bupi\s*pin\b", r"\bmpin\b", r"\batm\s*pin\b",
            r"\bpassword\b", r"\bupdate\s+(your\s+)?kyc\b", r"\bkyc\s+(expired|pending|update)\b",
            r"\baccount\s+(will\s+be\s+)?(blocked|frozen|suspended|closed)\b",
            r"\bkhata\s+band\b", r"\bkhate\s+band\b", r"\botp\s+(bhejo|sang|pathva)\b",
            r"\bcard\s+blocked\b",
        ],
    },
    {
        "category": "Remote Access / Screen Share Request",
        "weight": 30,
        "severity": "danger",
        "reason": "Pressures you to install remote-control apps like AnyDesk or TeamViewer.",
        "patterns": [
            r"\banydesk\b", r"\bteamviewer\b", r"\bquicksupport\b", r"\brustdesk\b",
            r"\bscreen\s*share\b", r"\bdownload\s+apk\b", r"\binstall\s+app\b",
        ],
    },
    {
        "category": "Lottery / Cashback / Loan / Job Bait",
        "weight": 24,
        "severity": "warning",
        "reason": "Offers unexpected prizes, cashback, instant loans, or easy daily income.",
        "patterns": [
            r"\blottery\b", r"\bkbc\b", r"\bcashback\b", r"\bwon\s+(rs|inr|lakh|crore|prize)\b",
            r"\binstant\s+loan\b", r"\bno\s+cibil\b", r"\bregistration\s+fee\b",
            r"\bpart[- ]time\s+job\b", r"\binaam\b", r"\babhinandan\b",
            r"\bcredit\s+card\s+(limit|upgrade|offer)\b",
        ],
    },
    {
        "category": "Urgency / Fear / Secrecy Pressure",
        "weight": 18,
        "severity": "warning",
        "reason": "Pushes secrecy or immediate action — classic social engineering on voice calls.",
        "patterns": [
            r"\bdo\s+not\s+disconnect\b", r"\bstay\s+on\s+(the\s+)?(call|line)\b",
            r"\bdon'?t\s+tell\s+anyone\b", r"\bwithin\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b",
            r"\bvideo\s+call\b", r"\bturant\b", r"\btattkal\b",
            r"\bimmediately\b", r"\burgent(ly)?\b", r"\bpay\s+(fine|penalty|fee)\b",
        ],
    },
]

HIGH_RISK_COUNTRY_PREFIXES = {
    "+92": "Pakistan (+92) — commonly spoofed for fake KBC/WhatsApp scams",
    "+234": "Nigeria (+234) — high-risk advance-fee scam origin",
    "+233": "Ghana (+233) — commonly abused for fraud calls",
    "+63": "Philippines (+63) — frequent scam call/text hub",
    "+855": "Cambodia (+855) — linked to cyber-scam call centers",
    "+95": "Myanmar (+95) — linked to task/crypto scam operations",
    "+44": "UK (+44) — verify carefully if claiming to be an Indian bank/agency",
    "+1": "US/Canada (+1) — verify carefully if claiming to be an Indian bank/agency",
}

AUTHORITY_KEYWORDS = (
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "rbi", "bank", "trai",
    "cbi", "police", "customs", "fedex", "dhl", "income tax", "aadhaar", "court",
    "electricity", "paytm", "phonepe", "amazon",
)


def _detect_number_series(raw_phone: str) -> dict[str, Any]:
    cleaned = (raw_phone or "").strip()
    digits = "".join(ch for ch in cleaned if ch.isdigit())
    has_plus = cleaned.startswith("+")

    info = {
        "raw": cleaned,
        "digits": digits,
        "series": "Unknown",
        "region_hint": "India / Standard",
        "flags": [],
        "points": 0,
    }

    if not digits:
        return info

    # Too short / too long check
    if len(digits) < 7 or len(digits) > 15:
        info["series"] = "Invalid / Unusual Length"
        info["points"] += 16
        info["flags"].append(("Unusual Phone Number Length", f"Contains {len(digits)} digits; may be masked or spoofed.", 16, "warning"))
        return info

    # Check high-risk international prefix
    if has_plus:
        for pref, note in HIGH_RISK_COUNTRY_PREFIXES.items():
            if cleaned.startswith(pref):
                info["series"] = f"International ({pref})"
                info["region_hint"] = note
                info["points"] += 26
                info["flags"].append(("International Prefix Alert", f"Call originates from {note}.", 26, "danger"))
                return info
        if cleaned.startswith("+91") and len(digits) == 12:
            digits = digits[2:]
            info["digits"] = digits
            info["region_hint"] = "India (+91)"
    elif len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
        info["digits"] = digits
        info["region_hint"] = "India (+91)"
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
        info["digits"] = digits

    # TRAI 140xx series (promotional telemarketers)
    if digits.startswith("140") and len(digits) >= 8:
        info["series"] = "140x Promotional Telemarketer"
        info["points"] += 22
        info["flags"].append(("Registered Telemarketing Series (140x)", "TRAI allocates 140-prefix numbers to promotional/sales callers.", 22, "warning"))
        return info

    # TRAI 160xx series (official bank/service/transactional calls)
    if digits.startswith("160") and len(digits) >= 8:
        info["series"] = "160x Service / Transactional"
        info["region_hint"] = "India — TRAI 160 official service series"
        return info

    # 1800 toll-free
    if digits.startswith("1800") and len(digits) in (10, 11):
        info["series"] = "1800 Toll-Free"
        info["points"] += 6
        info["flags"].append(("Toll-Free Number", "Verify against the official website — scammers sometimes mimic toll-free lines.", 6, "warning"))
        return info

    # Personal Indian mobile (10 digits starting with 6-9)
    if len(digits) == 10 and digits[0] in "6789":
        info["series"] = "Personal Mobile (+91)"
        # Check fake / test / repeating patterns
        if len(set(digits)) <= 2:
            info["points"] += 22
            info["flags"].append(("Repeating Fake-Pattern Number", f"Number '{digits}' uses almost identical digits, typical of spoofed/placeholder callers.", 22, "warning"))
        elif digits in ("9876543210", "9123456789", "9012345678", "8765432109"):
            info["points"] += 18
            info["flags"].append(("Sequential Test/Fake Number", "Sequential digit pattern commonly seen in demo or spoofed entries.", 18, "warning"))
        return info

    # Short code or unusual virtual number
    info["series"] = "Non-Standard / VoIP Number"
    info["points"] += 14
    info["flags"].append(("Unusual Number Format", "Does not match standard Indian mobile, toll-free, or 160x service formats.", 14, "warning"))
    return info


def analyze_call(
    phone_number: str,
    caller_claim: str = "",
    transcript: str = "",
    community_report_count: int = 0,
    community_categories: list[str] | None = None,
) -> dict[str, Any]:
    """
    Analyze a suspicious incoming/missed phone call using number pattern checks,
    caller impersonation mismatch, fraud script detection, and community spam reports.
    """
    phone = (phone_number or "").strip()
    claim = (caller_claim or "").strip()
    script = (transcript or "").strip()

    if not phone and not script and not claim:
        raise ValueError("Please enter a phone number, caller claim, or what the caller said.")

    score = 0
    reasons: list[dict[str, Any]] = []
    checks: list[dict[str, str]] = []
    num_info = _detect_number_series(phone)

    if phone:
        score += num_info["points"]
        for cat, detail, pts, sev in num_info["flags"]:
            reasons.append({"category": cat, "detail": detail, "points": pts, "severity": sev})
        if num_info["series"] == "160x Service / Transactional":
            checks.append({"check": "Number Series", "status": "pass", "value": num_info["series"], "note": "Official TRAI transactional/service range."})
        elif num_info["points"] >= 20:
            checks.append({"check": "Number Series", "status": "danger", "value": num_info["series"], "note": num_info["region_hint"]})
        elif num_info["points"] > 0:
            checks.append({"check": "Number Series", "status": "warning", "value": num_info["series"], "note": num_info["region_hint"]})
        else:
            checks.append({"check": "Number Series", "status": "pass", "value": num_info["series"], "note": num_info["region_hint"]})

    # Community spam report check
    if community_report_count > 0:
        rep_pts = min(40, 22 + (community_report_count - 1) * 6)
        score += rep_pts
        cat_txt = ", ".join(community_categories or []) or "Reported spam"
        reasons.append({
            "category": "Community Spam Reports",
            "detail": f"This number was reported {community_report_count} time(s) by ShieldGuard users ({cat_txt}).",
            "points": rep_pts,
            "severity": "danger",
        })
        checks.append({"check": "Community Reports", "status": "danger", "value": f"{community_report_count} report(s)", "note": cat_txt})
    elif phone:
        checks.append({"check": "Community Reports", "status": "pass", "value": "0 reports", "note": "No prior reports in local ShieldGuard database."})

    # Authority impersonation vs personal mobile mismatch
    combined_text = f"{claim}\n{script}".strip()
    lower_combined = combined_text.lower()
    matched_auth = [a for a in AUTHORITY_KEYWORDS if re.search(rf"\b{re.escape(a)}\b", lower_combined)]
    if matched_auth and num_info["series"] in ("Personal Mobile (+91)", "140x Promotional Telemarketer", "Non-Standard / VoIP Number") or (
        matched_auth and num_info["series"].startswith("International")
    ):
        score += 24
        reasons.append({
            "category": "Authority / Bank Called From Personal/Unofficial Number",
            "detail": f"Claims authority ({', '.join(matched_auth[:3]).upper()}) while calling from '{num_info['series']}'. Official banks/agencies do not threaten over personal numbers.",
            "points": 24,
            "severity": "danger",
        })
        checks.append({"check": "Identity Consistency", "status": "danger", "value": "Mismatch", "note": f"'{matched_auth[0].upper()}' claim vs {num_info['series']}"})
    elif matched_auth:
        checks.append({"check": "Identity Consistency", "status": "warning", "value": "Verify Caller", "note": "Mentions a known organization; always verify independently."})
    else:
        checks.append({"check": "Identity Consistency", "status": "pass", "value": "Clean", "note": "No obvious authority impersonation mismatch."})

    # Fraud script detection
    if combined_text:
        matched_scripts = []
        for rule in CALL_SCRIPT_RULES:
            hits = []
            for pat in rule["patterns"]:
                for m in re.finditer(pat, combined_text, re.IGNORECASE):
                    txt = m.group(0).strip()
                    if txt.lower() not in [h.lower() for h in hits]:
                        hits.append(txt)
            if hits:
                matched_scripts.append(rule["category"])
                score += rule["weight"]
                reasons.append({
                    "category": rule["category"],
                    "detail": f"{rule['reason']} Matched: {', '.join(hits[:4])}.",
                    "points": rule["weight"],
                    "severity": rule["severity"],
                })
        checks.append({
            "check": "Voice Script Patterns",
            "status": "danger" if matched_scripts else "pass",
            "value": f"{len(matched_scripts)} pattern(s)" if matched_scripts else "Clean",
            "note": ", ".join(matched_scripts[:2]) if matched_scripts else "No known scam call script detected.",
        })

    final_score = max(0, min(100, int(round(score))))
    level = get_risk_level(final_score)
    reasons.sort(key=lambda r: r["points"], reverse=True)

    if level == "High Risk":
        recommendations = [
            "Hang up immediately and BLOCK this number. Do NOT stay on the call or switch to video call.",
            "Never share OTP, UPI PIN, CVV, Aadhaar, or install AnyDesk/TeamViewer on a caller's instruction.",
            "Report suspected scam calls on Chakshu Portal (sancharsaathi.gov.in) or call 1930 if money was lost.",
            "Use the 'Report Number to Community DB' button below to warn future ShieldGuard users.",
        ]
    elif level == "Suspicious":
        recommendations = [
            "Be cautious — never share personal details or callback the same number directly.",
            "If they claimed to represent your bank or telecom, call the official number printed on your card or website.",
            "Enable spam call protection in your phone dialer (e.g. Google Phone / DND via TRAI).",
        ]
    else:
        recommendations = [
            "No major spam or fraud call indicators were detected.",
            "Still never share OTPs or PINs over voice calls, even with familiar-sounding numbers.",
        ]

    return {
        "scan_type": "Call",
        "phone_number": phone or "(not provided)",
        "caller_claim": claim or "(none)",
        "transcript": script,
        "risk_score": final_score,
        "risk_level": level,
        "risk_color": get_risk_color(level),
        "parsed": {
            "number": phone or "(none)",
            "series": num_info["series"],
            "region_hint": num_info["region_hint"],
            "community_reports": str(community_report_count),
        },
        "checks": checks,
        "reasons": reasons,
        "flags": [r["category"] for r in reasons],
        "recommendations": recommendations,
        "disclaimer": DISCLAIMER_TEXT,
    }


# ---------------------------------------------------------------------------
# Local Password Strength & Entropy Analyzer (Never Stores Passwords)
# ---------------------------------------------------------------------------

COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "qwerty123", "admin", "admin123", "welcome", "letmein",
    "india123", "pass123", "abc123", "iloveyou", "monkey", "dragon", "football",
}


def analyze_password(password: str) -> dict[str, Any]:
    """Evaluate password entropy, pattern weaknesses, and estimated crack resistance."""
    pw = password or ""
    if not pw:
        raise ValueError("Please enter a password to check.")

    length = len(pw)
    has_lower = bool(re.search(r"[a-z]", pw))
    has_upper = bool(re.search(r"[A-Z]", pw))
    has_digit = bool(re.search(r"\d", pw))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", pw))

    charset = 0
    if has_lower: charset += 26
    if has_upper: charset += 26
    if has_digit: charset += 10
    if has_symbol: charset += 33

    entropy = round(length * math.log2(charset), 1) if charset > 0 else 0.0
    issues: list[str] = []
    tips: list[str] = []
    score = 0

    if length >= 14: score += 35
    elif length >= 10: score += 26
    elif length >= 8: score += 16
    else:
        score += 6
        issues.append("Too short — aim for at least 12–14 characters.")

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 12

    lower_pw = pw.lower()
    if lower_pw in COMMON_WEAK_PASSWORDS:
        score = min(score, 12)
        issues.append("Matches a commonly breached password used in dictionary attacks.")
    if re.search(r"(.)\1{2,}", pw):
        score -= 10
        issues.append("Contains 3+ repeating characters in a row.")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwerty|asdf)", lower_pw):
        score -= 12
        issues.append("Contains a predictable keyboard walk or sequence.")
    if re.search(r"(19\d{2}|20\d{2})$", pw):
        score -= 8
        issues.append("Ends with a year suffix (easily guessed by attackers).")

    score = max(0, min(100, int(score)))
    if not has_upper: tips.append("Add uppercase letters (A–Z).")
    if not has_digit: tips.append("Add digits (0–9).")
    if not has_symbol: tips.append("Add symbols (!@#$%^&*).")
    if length < 12: tips.append("Use a 3–4 word passphrase (e.g. River-Mango-Cloud-42!).")
    if not tips: tips.append("Great password! Store it safely in a password manager and enable 2FA.")

    if score >= 80:
        label, color = "Very Strong", "safe"
    elif score >= 60:
        label, color = "Strong", "safe"
    elif score >= 38:
        label, color = "Moderate", "suspicious"
    else:
        label, color = "Weak", "high-risk"

    # Very rough offline crack-time estimate at 1e9 guesses/sec
    guesses = 2 ** min(entropy, 120)
    seconds = guesses / 1e9
    if seconds < 1:
        crack_time = "Instantly"
    elif seconds < 60:
        crack_time = f"{int(seconds)} seconds"
    elif seconds < 3600:
        crack_time = f"{int(seconds / 60)} minutes"
    elif seconds < 86400:
        crack_time = f"{int(seconds / 3600)} hours"
    elif seconds < 31536000:
        crack_time = f"{int(seconds / 86400)} days"
    elif seconds < 31536000 * 1000:
        crack_time = f"{int(seconds / 31536000)} years"
    else:
        crack_time = "Centuries+"

    return {
        "score": score,
        "label": label,
        "color": color,
        "length": length,
        "entropy_bits": entropy,
        "crack_time": crack_time,
        "checks": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        "issues": issues,
        "tips": tips,
    }
