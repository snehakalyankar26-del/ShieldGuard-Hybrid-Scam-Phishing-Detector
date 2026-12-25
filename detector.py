"""
detector.py
-----------
Rule-Based Detection Engine for the
Personal Digital Safety and Scam Detection System.

Contains three independent analyzers:
1. analyze_message(message, channel="SMS")
2. analyze_url(raw_url)
3. analyze_email(sender, subject, body, reply_to="")

Each analyzer calculates a dynamic risk score from 0 to 100 using weighted
heuristic rules and returns clear reasons, matched indicators, structured
checks, and safety recommendations.

Note: Risk scores are heuristic estimates intended to support awareness,
NOT guaranteed verdicts.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Constants & Rule Dictionaries
# ---------------------------------------------------------------------------

SAFE_MAX = 29
SUSPICIOUS_MAX = 64

DISCLAIMER_TEXT = (
    "Disclaimer: Risk scores are rule-based heuristic estimates, not guarantees "
    "of safety or fraud. Always verify suspicious communications independently "
    "through official websites, apps, or customer care numbers."
)

# Popular brands frequently impersonated in phishing URLs and messages
POPULAR_BRANDS = {
    "google": ["google.com", "google.co.in", "gmail.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "flipkart": ["flipkart.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com", "fb.com"],
    "youtube": ["youtube.com"],
    "linkedin": ["linkedin.com"],
    "sbi": ["onlinesbi.sbi", "sbi.co.in", "bank.sbi"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com", "kotakbank.com"],
    "pnb": ["pnbindia.in", "netpnb.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com"],
    "irctc": ["irctc.co.in"],
    "uidai": ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
    "incometax": ["incometax.gov.in", "incometaxindia.gov.in"],
    "indiapost": ["indiapost.gov.in"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
    "bluedart": ["bluedart.com"],
    "dropbox": ["dropbox.com"],
}

# Known URL shortening services that hide the real destination URL
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
    "buff.ly", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at", "rebrand.ly",
    "s.id", "v.gd", "lnkd.in", "bit.do", "cli.re",
}

# Free email providers often abused when impersonating banks/government bodies
FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "yahoo.in", "hotmail.com", "outlook.com",
    "live.com", "rediffmail.com", "aol.com", "proton.me", "protonmail.com",
    "mail.com", "gmx.com", "zoho.com", "yandex.com", "icloud.com",
}

# High-abuse / commonly flagged top-level domains (TLDs)
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".zip", ".mov", ".work", ".rest", ".support", ".online",
    ".site", ".website", ".space", ".cam", ".icu", ".club", ".vip",
    ".monster", ".quest", ".shop", ".loan", ".win", ".bid", ".stream",
}

# Dangerous executable / mobile installer extensions in URLs
RISKY_EXTENSIONS = (
    ".apk", ".exe", ".bat", ".cmd", ".scr", ".vbs", ".js",
    ".msi", ".pif", ".ps1", ".hta", ".jar", ".zip", ".rar",
)

# Keywords frequently appearing in phishing URLs
URL_PHISHING_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "update", "kyc", "secure", "account", "banking", "bank", "password",
    "passwd", "otp", "pin", "cvv", "confirm", "suspended", "suspend",
    "blocked", "unlock", "refund", "reward", "prize", "claim", "free",
    "winner", "lottery", "gift", "bonus", "wallet", "upi", "webscr",
    "support", "helpdesk", "billing", "invoice", "auth", "validate",
    "aadhaar", "pan-update", "electricity", "challan", "parcel",
]

# Weighted rule patterns for scam message detection
MESSAGE_RULE_GROUPS = [
    {
        "category": "Urgency & Panic Language",
        "weight": 18,
        "per_extra": 4,
        "max_score": 26,
        "severity": "warning",
        "reason": "Uses urgent or pressure language designed to make you act quickly without verifying.",
        "patterns": [
            r"\burgent(ly)?\b", r"\bimmediately\b", r"\bact\s+now\b",
            r"\blast\s+chance\b", r"\bexpires?\s+(today|soon|tonight|in\s+\d+)\b",
            r"\bwithin\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b",
            r"\bfinal\s+(notice|warning|reminder)\b",
            r"\bdo\s+not\s+ignore\b", r"\brespond\s+(asap|immediately)\b",
            r"\btoday\s+only\b", r"\baccount\s+will\s+be\s+(blocked|suspended|closed|deactivated|frozen)\b",
            r"\bservice\s+will\s+be\s+(disconnected|stopped|suspended)\b",
        ],
    },
    {
        "category": "Credential & OTP Harvesting",
        "weight": 30,
        "per_extra": 6,
        "max_score": 42,
        "severity": "danger",
        "reason": "Asks for sensitive authentication details such as OTP, PIN, CVV, or passwords.",
        "patterns": [
            r"\bshare\s+(your\s+)?(otp|pin|cvv|password|passcode|mpin|upi\s*pin)\b",
            r"\bsend\s+(me\s+)?(your\s+)?(otp|pin|cvv|password|code)\b",
            r"\benter\s+(your\s+)?(otp|pin|cvv|password|card\s+details|bank\s+details)\b",
            r"\bverify\s+(your\s+)?(otp|pin|password|card|bank\s+account)\b",
            r"\bone[- ]time\s+password\b",
            r"\b(otp|cvv|atm\s*pin|upi\s*pin|mpin|net\s*banking\s*password)\b",
            r"\baadhaar\s*(number|no|details|card)?\b",
            r"\bpan\s*(card|number|no|details)\b",
            r"\bcredit\s*card\s*(number|details|info)\b",
            r"\bdebit\s*card\s*(number|details|info)\b",
        ],
    },
    {
        "category": "KYC / Bank / Utility Suspension Lure",
        "weight": 22,
        "per_extra": 5,
        "max_score": 32,
        "severity": "danger",
        "reason": "Impersonates a bank, KYC, telecom, or utility disconnection alert to trigger panic.",
        "patterns": [
            r"\bupdate\s+(your\s+)?kyc\b", r"\bkyc\s+(expired|pending|suspended|verification|update|incomplete)\b",
            r"\bsim\s+(will\s+be\s+)?(blocked|deactivated|suspended)\b",
            r"\belectricity\s+(bill|power|connection)\b",
            r"\bpower\s+will\s+be\s+(disconnected|cut)\b",
            r"\bbank\s+account\s+(blocked|frozen|suspended|locked|deactivated)\b",
            r"\byono\b", r"\bunauthorized\s+(login|transaction|access|activity)\b",
            r"\bsuspicious\s+(activity|login|transaction)\b",
            r"\bre[- ]?activate\s+(your\s+)?account\b",
            r"\bpending\s+refund\b", r"\btax\s+refund\b",
        ],
    },
    {
        "category": "Prize, Lottery & Fake Reward Bait",
        "weight": 22,
        "per_extra": 5,
        "max_score": 32,
        "severity": "danger",
        "reason": "Promises unexpected money, prizes, cashback, or lottery winnings—a classic scam lure.",
        "patterns": [
            r"\bcongratulations?\b", r"\byou\s+(have\s+)?won\b",
            r"\blucky\s+(winner|draw|user|customer)\b",
            r"\blottery\b", r"\bjackpot\b", r"\bclaim\s+(your\s+)?(prize|reward|bonus|cashback|gift)\b",
            r"\bfree\s+(gift|iphone|laptop|voucher|money|cash)\b",
            r"\bcashback\s+(of|worth|received|reward)\b",
            r"\bkbc\b", r"\bcash\s+prize\b", r"\bprocessing\s+fee\b",
            r"\bregistration\s+fee\b", r"\badvance\s+fee\b",
            r"\b(?:rs\.?|inr|₹|\$|usd)\s?\d[\d,]*(?:\s*(?:lakh|crore|million|thousand))?\s*(?:won|prize|bonus|reward|credited|approved|loan)?\b",
        ],
    },
    {
        "category": "Job / Investment / Crypto Scam Signals",
        "weight": 20,
        "per_extra": 5,
        "max_score": 30,
        "severity": "warning",
        "reason": "Promotes unrealistic earnings, part-time rating tasks, or guaranteed investment returns.",
        "patterns": [
            r"\bwork\s+from\s+home\b", r"\bpart[- ]time\s+job\b",
            r"\bearn\s+(?:rs\.?|inr|₹|\$)?\s?\d[\d,]*\s*(daily|per\s+day|weekly|per\s+hour)\b",
            r"\bguaranteed\s+(returns?|profit|income)\b",
            r"\bdouble\s+your\s+money\b", r"\bcrypto\s*(trading|investment|profit|mining|double)\b",
            r"\btask\s+(bonus|commission|scam|prepaid)\b",
            r"\blike\s+(and|&)\s+subscribe\b", r"\breview\s+hotels?\b",
            r"\binstant\s+loan\s+(approved|without\s+documents?)\b",
            r"\bno\s+cibil\b", r"\bpre[- ]approved\s+loan\b",
        ],
    },
    {
        "category": "Threat, Legal & Digital Arrest Intimidation",
        "weight": 26,
        "per_extra": 6,
        "max_score": 38,
        "severity": "danger",
        "reason": "Uses fear of arrest, police, customs, or legal action to force immediate payment or compliance.",
        "patterns": [
            r"\bdigital\s+arrest\b", r"\barrest\s+warrant\b",
            r"\blegal\s+action\b", r"\bcourt\s+notice\b",
            r"\bpolice\s+(case|complaint|station|verification)\b",
            r"\bcbi\b", r"\bcustoms\s+(seized|held|parcel|clearance)\b",
            r"\bparcel\s+(contains|seized|held|illegal|drugs?)\b",
            r"\bmoney\s+laundering\b", r"\bincome\s+tax\s+notice\b",
            r"\bpay\s+(fine|penalty|challan)\s+(now|immediately|today)\b",
            r"\be[- ]?challan\b", r"\bblackmail\b", r"\bsextortion\b",
        ],
    },
    {
        "category": "Payment / QR Code / Remote Access Trap",
        "weight": 24,
        "per_extra": 6,
        "max_score": 34,
        "severity": "danger",
        "reason": "Directs you to scan a QR code, install remote access apps, or transfer money to receive funds.",
        "patterns": [
            r"\bscan\s+(this\s+|the\s+)?qr\b", r"\banydesk\b", r"\bteamviewer\b",
            r"\bquicksupport\b", r"\brustdesk\b", r"\bscreen\s*share\b",
            r"\bdownload\s+(this\s+)?(apk|app|file)\b",
            r"\binstall\s+.*?(?:apk|app|support)\b",
            r"\bgift\s+cards?\b", r"\bwire\s+transfer\b",
            r"\bupi\s+collect\b", r"\bsend\s+money\s+to\s+receive\b",
            r"\benter\s+pin\s+to\s+receive\b",
        ],
    },
    {
        "category": "Authority / Brand Impersonation",
        "weight": 12,
        "per_extra": 3,
        "max_score": 18,
        "severity": "warning",
        "reason": "Mentions major banks, government bodies, or well-known services commonly impersonated by scammers.",
        "patterns": [
            r"\brbi\b", r"\bsbi\b", r"\bhdfc\b", r"\bicici\b",
            r"\bpaytm\b", r"\bphonepe\b", r"\bgoogle\s*pay\b",
            r"\bincome\s*tax\b", r"\buidai\b", r"\baadhaar\b",
            r"\bwhatsapp\s+(team|support|lottery|prize)\b",
            r"\bamazon\s+(refund|order|delivery|prize)\b",
            r"\bfedex\b", r"\bdhl\b", r"\bindia\s*post\b",
            r"\bcustomer\s+(care|support)\b",
        ],
    },
    {
        "category": "Suspicious Off-Platform Redirect",
        "weight": 10,
        "per_extra": 3,
        "max_score": 16,
        "severity": "warning",
        "reason": "Pushes communication toward unverified numbers, Telegram groups, or direct links.",
        "patterns": [
            r"\bclick\s+(here|the\s+link|below|now)\b",
            r"\btap\s+(here|the\s+link|below)\b",
            r"\bcall\s+(?:immediately|now|us|on)\s*(?:\+?\d[\d\-\s]{7,})?\b",
            r"\bcontact\s+on\s+whatsapp\b", r"\bjoin\s+(our\s+)?telegram\b",
            r"\bt\.me/\S+\b", r"\bwa\.me/\S+\b", r"\bDM\s+me\b",
        ],
    },
    {
        "category": "Regional Scam Phrases (Hinglish / Marathi)",
        "weight": 22,
        "per_extra": 5,
        "max_score": 34,
        "severity": "danger",
        "reason": "Uses common Romanized Hindi/Hinglish or Marathi scam phrases targeting Indian mobile users.",
        "patterns": [
            r"\bband\s+ho\s+jayeg[ai]\b", r"\bband\s+honar\s+aahe\b",
            r"\bkhata\s+(band|block|suspend)\b", r"\bkhate\s+(band|block)\b",
            r"\botp\s+(bhejo|pathva|share\s+karo|sang)\b",
            r"\bkyc\s+(update\s+karo|update\s+kara|poora\s+karo)\b",
            r"\bturant\s+(sampark|call|update|bhejo|click)\b",
            r"\btattkal\s+(kyc|update|sampark)\b",
            r"\binaam\s+(jeeta|mila)\b", r"\babhinandan\b",
            r"\bpaise\s+(bhejo|pane\s+ke\s+liye|ghenyasaathi)\b",
            r"\bdigital\s+giraftari\b", r"\bbijli\s+ka\s+bill\b",
            r"\bline\s+kat\s+jayegi\b", r"\bghar\s+baithe\s+.*?(?:kamaye|kamao)\b",
            r"\bpin\s+(dale|taka)\b",
        ],
    },
]

# Email-specific phishing rule groups
EMAIL_GENERIC_GREETINGS = [
    r"^\s*dear\s+(customer|user|member|valued\s+customer|account\s+holder|sir/madam|client|winner|friend)\b",
    r"^\s*hello\s+(customer|user|member|valued\s+user)\b",
]

EMAIL_SENSITIVE_INFO_PATTERNS = [
    (r"\b(password|passcode|pin|mpin|login\s+credentials?)\b", "Password / login credentials"),
    (r"\b(otp|one[- ]time\s+password|verification\s+code|security\s+code)\b", "One-time password (OTP)"),
    (r"\b(cvv|cvc|card\s+number|credit\s+card|debit\s+card|expiry\s+date)\b", "Payment card details"),
    (r"\b(bank\s+account|account\s+number|routing\s+number|ifsc|swift\s+code)\b", "Bank account details"),
    (r"\b(ssn|social\s+security|aadhaar|pan\s+(?:card|number)|passport\s+number)\b", "Government ID number"),
    (r"\b(date\s+of\s+birth|dob|mother'?s\s+maiden\s+name)\b", "Identity verification info"),
    (r"\b(billing\s+address|home\s+address|copy\s+of\s+(?:id|license|passport))\b", "Personal address / ID copy"),
]

EMAIL_SUBJECT_URGENCY_PATTERNS = [
    r"\burgent\b", r"\baction\s+required\b", r"\bimmediate\s+action\b",
    r"\baccount\s+(suspended|locked|blocked|compromised|terminated|disabled)\b",
    r"\bverify\s+(your\s+)?(account|identity|email|kyc)\b",
    r"\bfinal\s+(notice|warning|reminder)\b",
    r"\bsecurity\s+alert\b", r"\bunauthorized\b",
    r"\byou\s+won\b", r"\blottery\b", r"\binheritance\b",
    r"\binvoice\s+#?\d+\s*(overdue|unpaid|attached)\b",
    r"\bpassword\s+(expir|reset)\b", r"\brefund\b", r"\bpayment\s+failed\b",
]

EMAIL_ATTACHMENT_PATTERNS = [
    r"\bopen\s+(the\s+)?attached\b", r"\bsee\s+attached\s+(invoice|document|file|receipt)\b",
    r"\bdownload\s+(the\s+)?(attachment|invoice|file|form)\b",
    r"\benable\s+(macros?|editing|content)\b",
    r"\b\w+\.(zip|rar|exe|scr|js|vbs|apk|docm|xlsm|html|htm)\b",
]

EMAIL_ADVANCE_FEE_PATTERNS = [
    r"\bunclaimed\s+(funds?|money|inheritance)\b",
    r"\bnext\s+of\s+kin\b", r"\bmillion\s+(dollars?|usd|pounds?)\b",
    r"\btransfer\s+(?:fee|funds?)\b", r"\bgift\s+cards?\b",
    r"\bwestern\s+union\b", r"\bbitcoin\b", r"\bcrypto\s*wallet\b",
    r"\bconfidential\s+business\s+proposal\b",
    r"\bstrictly\s+confidential\b", r"\bprince\b",
]

# Leetspeak normalization map for catching obfuscated scam words like "0tp", "v3r1fy"
LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
})


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------

def get_risk_level(score: int) -> str:
    """Convert numeric risk score (0-100) to human-readable risk level."""
    score = max(0, min(100, int(round(score))))
    if score <= SAFE_MAX:
        return "Safe"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "High Risk"


def get_risk_color(level: str) -> str:
    """Return CSS status key for a given risk level."""
    if level == "Safe":
        return "safe"
    if level == "Suspicious":
        return "suspicious"
    return "high-risk"


def _clamp_score(value: float) -> int:
    return max(0, min(100, int(round(value))))


def _normalize_leet(text: str) -> str:
    """Normalize basic leetspeak substitutions to detect obfuscated keywords."""
    return text.lower().translate(LEET_MAP)


def _levenshtein(a: str, b: str) -> int:
    """Simple Levenshtein edit distance to catch typosquatting like 'paypa1' or 'amaz0n'."""
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_urls(text: str) -> list[str]:
    """Extract unique HTTP/HTTPS/www/shortened URLs from free-form text."""
    pattern = re.compile(
        r"(?:https?://[^\s<>'\"()]+|www\.[^\s<>'\"()]+|"
        r"\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co|shorturl\.at)/[^\s<>'\"()]+)",
        re.IGNORECASE,
    )
    found: list[str] = []
    seen = set()
    for match in pattern.findall(text):
        cleaned = match.rstrip(".,;:!?]>'\"")
        if cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            found.append(cleaned)
    return found


def _extract_registered_domain(host: str) -> tuple[str, str, str]:
    """
    Split a hostname into (subdomain, root_domain, tld).
    Handles common two-part country TLDs like .co.in, .gov.in, .org.in, .co.uk.
    """
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) < 2:
        return "", host, ""

    two_part_tlds = {
        "co.in", "gov.in", "org.in", "ac.in", "net.in", "edu.in",
        "co.uk", "org.uk", "gov.uk", "com.au", "co.nz", "co.jp",
    }
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_part_tlds:
        tld = "." + ".".join(parts[-2:])
        root_domain = ".".join(parts[-3:])
        subdomain = ".".join(parts[:-3])
    else:
        tld = "." + parts[-1]
        root_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])

    return subdomain, root_domain, tld


def _build_unique_list(items: list[str]) -> list[str]:
    seen = set()
    out = []
    for item in items:
        key = item.strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(item.strip())
    return out


# ---------------------------------------------------------------------------
# 1. Suspicious URL Analyzer
# ---------------------------------------------------------------------------

def analyze_url(raw_url: str, trusted_domains: set[str] | None = None) -> dict[str, Any]:
    """
    Analyze a website URL for phishing, deception, and structural anomalies.
    Returns a detailed dictionary with score (0-100), risk level, checks,
    parsed components, reasons, and safety recommendations.
    """
    original = (raw_url or "").strip()
    if not original:
        raise ValueError("Please enter a URL to analyze.")

    score = 0
    reasons: list[dict[str, Any]] = []
    checks: list[dict[str, str]] = []
    recommendations: list[str] = []
    flags: list[str] = []

    def add_reason(title: str, detail: str, points: int, severity: str) -> None:
        nonlocal score
        score += points
        reasons.append({
            "category": title,
            "detail": detail,
            "points": points,
            "severity": severity,
        })
        flags.append(title)

    # Check for dangerous non-web schemes
    lower_orig = original.lower()
    if lower_orig.startswith(("javascript:", "data:", "vbscript:", "file:")):
        add_reason(
            "Dangerous URL Scheme",
            f"Uses '{lower_orig.split(':')[0]}:' scheme which can execute scripts or access local data.",
            55,
            "danger",
        )
        checks.append({
            "check": "URL Protocol",
            "status": "danger",
            "value": lower_orig.split(":")[0] + ":",
            "note": "Potentially malicious non-HTTP scheme detected.",
        })
        final_score = _clamp_score(score)
        level = get_risk_level(final_score)
        return {
            "scan_type": "URL",
            "url": original,
            "risk_score": final_score,
            "risk_level": level,
            "risk_color": get_risk_color(level),
            "parsed": {
                "scheme": lower_orig.split(":")[0],
                "host": "N/A",
                "subdomain": "N/A",
                "root_domain": "N/A",
                "tld": "N/A",
                "port": "N/A",
                "path": original,
                "query": "",
                "length": len(original),
            },
            "reasons": reasons,
            "checks": checks,
            "flags": flags,
            "recommendations": [
                "Do NOT open or paste this link into a browser address bar.",
                "Report the source of this link to your IT team or cyber helpline.",
            ],
            "disclaimer": DISCLAIMER_TEXT,
        }

    # Normalize URL lacking explicit scheme for parsing
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original))
    url_to_parse = original if has_scheme else f"http://{original}"

    # Check for spaces or control characters
    if re.search(r"\s", original):
        add_reason(
            "Malformed Whitespace",
            "Contains whitespace characters, which are unusual in legitimate URLs.",
            15,
            "warning",
        )

    parsed = urlparse(url_to_parse)
    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    host = (parsed.hostname or "").lower()
    port = parsed.port
    path = parsed.path or ""
    query = parsed.query or ""

    if not host or ("." not in host and not _is_ip(host) and host != "localhost"):
        raise ValueError("The input does not look like a valid website URL or domain name.")

    subdomain, root_domain, tld = _extract_registered_domain(host)

    # 1. Protocol (HTTPS vs HTTP)
    if not has_scheme:
        add_reason(
            "Missing Protocol",
            "No HTTPS/HTTP scheme provided; encrypted connection cannot be verified.",
            8,
            "warning",
        )
        checks.append({
            "check": "HTTPS Encryption",
            "status": "warning",
            "value": "Missing (assumed HTTP)",
            "note": "Always verify a site uses valid HTTPS before entering data.",
        })
    elif scheme == "http":
        add_reason(
            "Unencrypted HTTP Connection",
            "Uses HTTP instead of HTTPS. Data transmitted on this site is not encrypted.",
            16,
            "warning",
        )
        checks.append({
            "check": "HTTPS Encryption",
            "status": "warning",
            "value": "HTTP (Not Secure)",
            "note": "Legitimate banking and login sites always use HTTPS.",
        })
    elif scheme == "https":
        checks.append({
            "check": "HTTPS Encryption",
            "status": "pass",
            "value": "HTTPS",
            "note": "Uses encrypted transport (note: phishing sites can also have HTTPS).",
        })
    else:
        add_reason(
            "Unusual Protocol",
            f"Uses uncommon scheme '{scheme}://'.",
            22,
            "warning",
        )
        checks.append({
            "check": "HTTPS Encryption",
            "status": "warning",
            "value": scheme.upper(),
            "note": "Unexpected protocol scheme.",
        })

    # 2. Raw IP address instead of domain name
    if _is_ip(host):
        add_reason(
            "Raw IP Address Host",
            f"Uses raw IP address '{host}' instead of a registered domain name. Often used to hide fake login pages.",
            32,
            "danger",
        )
        checks.append({
            "check": "Domain Structure",
            "status": "danger",
            "value": f"IP Address ({host})",
            "note": "Reputable organizations use domain names, not raw IPs.",
        })
    else:
        checks.append({
            "check": "Domain Structure",
            "status": "pass",
            "value": root_domain,
            "note": "Standard domain name format.",
        })

    # 3. '@' symbol trick (browser ignores everything before '@')
    if "@" in netloc or "@" in original.split("?")[0]:
        add_reason(
            "Deceptive '@' Symbol",
            "Contains '@' in the URL. Attackers use this to make the link look like a trusted site while redirecting elsewhere.",
            30,
            "danger",
        )
        checks.append({
            "check": "URL Obfuscation (@)",
            "status": "danger",
            "value": "Detected",
            "note": "Classic phishing URL masking trick.",
        })
    else:
        checks.append({
            "check": "URL Obfuscation (@)",
            "status": "pass",
            "value": "Clean",
            "note": "No credential-masking '@' character found.",
        })

    # 4. Punycode / Homograph attack indicator
    if "xn--" in host:
        add_reason(
            "Punycode / Homograph Domain",
            "Contains 'xn--' encoded characters which may imitate trusted brand letters using lookalike symbols.",
            28,
            "danger",
        )
        checks.append({
            "check": "Homograph Check",
            "status": "danger",
            "value": "Punycode (xn--)",
            "note": "Possible lookalike internationalized domain.",
        })
    else:
        checks.append({
            "check": "Homograph Check",
            "status": "pass",
            "value": "Clean",
            "note": "No punycode encoding detected.",
        })

    # 5. URL Shortener
    if root_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        add_reason(
            "Shortened URL",
            f"Uses URL shortener '{root_domain}' which hides the actual destination website.",
            32,
            "warning",
        )
        checks.append({
            "check": "URL Shortener",
            "status": "warning",
            "value": root_domain,
            "note": "Hidden destination. Avoid clicking unless you trust the sender.",
        })
    else:
        checks.append({
            "check": "URL Shortener",
            "status": "pass",
            "value": "Direct Link",
            "note": "Not a known URL shortening service.",
        })

    # 6. Suspicious TLD check
    if not _is_ip(host) and tld in SUSPICIOUS_TLDS:
        add_reason(
            "High-Risk Top-Level Domain (TLD)",
            f"Uses TLD '{tld}', which is frequently abused for disposable phishing and scam websites.",
            20,
            "warning",
        )
        checks.append({
            "check": "Domain TLD Reputation",
            "status": "warning",
            "value": tld,
            "note": "Commonly seen on newly registered scam domains.",
        })
    elif not _is_ip(host):
        is_gov_edu = tld in {".gov", ".gov.in", ".edu", ".edu.in", ".ac.in", ".nic.in"}
        checks.append({
            "check": "Domain TLD Reputation",
            "status": "pass",
            "value": tld or "N/A",
            "note": "Official government/education TLD." if is_gov_edu else "Standard TLD.",
        })

    # 7. Brand impersonation & typosquatting check
    domain_label = root_domain.split(".")[0] if root_domain else ""
    label_tokens = [tok for tok in domain_label.split("-") if tok] + [domain_label.replace("-", "")]
    impersonation_found = False
    for brand, official_domains in POPULAR_BRANDS.items():
        if root_domain in official_domains:
            continue
        # Brand appears inside subdomain or unrelated root domain
        if brand in subdomain.replace("-", "") or (brand in domain_label.replace("-", "") and len(brand) >= 3):
            add_reason(
                "Brand Impersonation Detected",
                f"Mentions '{brand}' outside its official domain ({', '.join(official_domains[:2])}). Real host is '{root_domain}'.",
                32,
                "danger",
            )
            impersonation_found = True
            checks.append({
                "check": "Brand Authenticity",
                "status": "danger",
                "value": f"Possible '{brand}' spoof",
                "note": f"Does not match official domain ({official_domains[0]}).",
            })
            break

        # Typosquatting via edit distance + basic leetspeak normalization across domain tokens
        if len(brand) >= 5:
            matched_typo = None
            for tok in label_tokens:
                norm_tok = _normalize_leet(tok)
                if abs(len(norm_tok) - len(brand)) <= 1:
                    dist = _levenshtein(norm_tok, brand)
                    if dist == 1 or (norm_tok == brand and root_domain not in official_domains):
                        matched_typo = tok
                        break
            if matched_typo:
                add_reason(
                    "Possible Typosquatting Domain",
                    f"Domain part '{matched_typo}' closely resembles '{brand}' (likely spelling trick/lookalike).",
                    32,
                    "danger",
                )
                impersonation_found = True
                checks.append({
                    "check": "Brand Authenticity",
                    "status": "danger",
                    "value": f"Lookalike of '{brand}'",
                    "note": "Closely mimics a known brand name.",
                })
                break

    if not impersonation_found and not _is_ip(host):
        checks.append({
            "check": "Brand Authenticity",
            "status": "pass",
            "value": "No Spoof Detected",
            "note": "Does not appear to impersonate major tracked brands.",
        })

    # 8. Phishing keywords in domain/path/query
    searchable_url = (host + path + "?" + query).lower()
    matched_kw = []
    for kw in URL_PHISHING_KEYWORDS:
        if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", searchable_url):
            matched_kw.append(kw)
    if matched_kw:
        shown = ", ".join(matched_kw[:6])
        kw_points = min(28, 10 + (len(matched_kw) - 1) * 5)
        severity = "danger" if len(matched_kw) >= 3 else "warning"
        # Reduce false positives on official known domains
        is_official = any(root_domain in domains for domains in POPULAR_BRANDS.values())
        if is_official and len(matched_kw) <= 2:
            kw_points = 0
            checks.append({
                "check": "Suspicious Keywords",
                "status": "pass",
                "value": f"Official domain ({shown})",
                "note": "Common login/account keywords on an official domain.",
            })
        else:
            add_reason(
                "Phishing Keywords in URL",
                f"Contains sensitive/lure keywords: {shown}.",
                kw_points,
                severity,
            )
            checks.append({
                "check": "Suspicious Keywords",
                "status": severity,
                "value": f"{len(matched_kw)} found",
                "note": f"Keywords: {shown}",
            })
    else:
        checks.append({
            "check": "Suspicious Keywords",
            "status": "pass",
            "value": "None",
            "note": "No common phishing keywords found in the URL.",
        })

    # 9. Subdomain depth, hyphens, digits & URL length
    subdomain_count = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    if subdomain_count >= 3:
        add_reason(
            "Excessive Subdomains",
            f"Has {subdomain_count} subdomain levels ('{subdomain}'). Scammers stack subdomains to hide the true domain.",
            16,
            "warning",
        )
    elif subdomain_count == 2 and subdomain not in ("www.m", "m.www"):
        add_reason(
            "Multiple Subdomains",
            f"Has {subdomain_count} subdomain levels ('{subdomain}'). Verify the root domain '{root_domain}'.",
            8,
            "warning",
        )

    url_len = len(original)
    if url_len > 120:
        add_reason(
            "Very Long URL",
            f"URL length is {url_len} characters. Long URLs are often used to obscure malicious targets.",
            14,
            "warning",
        )
        checks.append({
            "check": "URL Length",
            "status": "warning",
            "value": f"{url_len} chars",
            "note": "Unusually long URL.",
        })
    elif url_len > 75:
        add_reason(
            "Long URL",
            f"URL length is {url_len} characters; inspect carefully before clicking.",
            6,
            "warning",
        )
        checks.append({
            "check": "URL Length",
            "status": "warning",
            "value": f"{url_len} chars",
            "note": "Moderately long URL.",
        })
    else:
        checks.append({
            "check": "URL Length",
            "status": "pass",
            "value": f"{url_len} chars",
            "note": "Normal URL length.",
        })

    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        add_reason(
            "Excessive Hyphens in Domain",
            f"Hostname contains {hyphen_count} hyphens, which is common in hastily created phishing domains.",
            14,
            "warning",
        )
    elif hyphen_count == 2:
        add_reason(
            "Multiple Hyphens in Domain",
            f"Hostname contains {hyphen_count} hyphens. Double-check spelling carefully.",
            6,
            "warning",
        )

    # 10. Non-standard port
    if port and port not in (80, 443):
        add_reason(
            "Non-Standard Port",
            f"Specifies unusual port ':{port}'. Legitimate public websites typically use default ports (80/443).",
            15,
            "warning",
        )

    # 11. Double slash redirect in path
    if "//" in path:
        add_reason(
            "Suspicious Double Slash Redirect",
            "Contains '//' in the URL path, which can indicate an open redirect attempt.",
            12,
            "warning",
        )

    # 12. Risky download file extension
    lower_path = path.lower()
    for ext in RISKY_EXTENSIONS:
        if lower_path.endswith(ext):
            add_reason(
                "Risky File Download Link",
                f"Links directly to a '{ext}' file. Never install unknown APK or executable files from untrusted links.",
                26,
                "danger",
            )
            checks.append({
                "check": "File Download Risk",
                "status": "danger",
                "value": ext,
                "note": "Executable/archive download detected.",
            })
            break

    # Finalize score and recommendations
    trusted_match = False
    if trusted_domains:
        td_set = {d.strip().lower().lstrip(".") for d in trusted_domains if d.strip()}
        if root_domain in td_set or host in td_set or any(host.endswith("." + d) for d in td_set):
            trusted_match = True
            score = max(0, score - 40)
            checks.append({
                "check": "Trusted Allowlist",
                "status": "pass",
                "value": root_domain,
                "note": "Domain is in your personal trusted allowlist (risk score reduced by 40).",
            })

    final_score = _clamp_score(score)
    level = get_risk_level(final_score)

    if level == "High Risk":
        recommendations.extend([
            "Do NOT click this link or enter any personal, banking, or login details.",
            "If this claims to be your bank or a known service, open the official app or type the verified domain manually.",
            "If you already entered credentials, change your passwords immediately and enable 2FA.",
            "Report suspected phishing websites to cybercrime.gov.in or your browser's Safe Browsing portal.",
        ])
    elif level == "Suspicious":
        recommendations.extend([
            "Treat this link with caution and verify the sender through an independent channel before opening.",
            "Avoid downloading files or entering OTPs, passwords, or payment details on this page.",
            "For shortened links, use a trusted URL expander to inspect the destination first.",
        ])
    else:
        recommendations.extend([
            "No major structural phishing indicators were detected in this URL.",
            "Still double-check the exact domain spelling in your browser address bar before signing in.",
            "Keep your browser and antivirus software updated for continuous protection.",
        ])

    return {
        "scan_type": "URL",
        "url": original,
        "risk_score": final_score,
        "risk_level": level,
        "risk_color": get_risk_color(level),
        "parsed": {
            "scheme": scheme or "missing",
            "host": host,
            "subdomain": subdomain or "(none)",
            "root_domain": root_domain,
            "tld": tld or "(none)",
            "port": str(port) if port else "default",
            "path": path or "/",
            "query": query or "(none)",
            "length": url_len,
        },
        "reasons": reasons,
        "checks": checks,
        "flags": _build_unique_list(flags),
        "recommendations": recommendations,
        "trusted_match": trusted_match,
        "disclaimer": DISCLAIMER_TEXT,
    }


def _is_ip(host: str) -> bool:
    """Return True if host is a valid IPv4 or IPv6 literal."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# 2. Scam Message Analyzer (SMS / WhatsApp / Social)
# ---------------------------------------------------------------------------

def analyze_message(message: str, channel: str = "SMS", use_ml: bool = True) -> dict[str, Any]:
    """
    Analyze an SMS, WhatsApp, or social message for scam keywords,
    urgency, obfuscation, suspicious phone numbers, and embedded URLs.
    """
    text = (message or "").strip()
    if not text:
        raise ValueError("Please enter or paste a message to analyze.")
    if len(text) < 5:
        raise ValueError("Message is too short. Please enter a complete message.")

    score = 0
    reasons: list[dict[str, Any]] = []
    matched_keywords: list[str] = []
    recommendations: list[str] = []

    normalized_text = _normalize_leet(text)

    # 1. Run weighted rule groups against original text
    for group in MESSAGE_RULE_GROUPS:
        group_hits: list[str] = []
        for pattern in group["patterns"]:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                phrase = m.group(0).strip()
                if phrase and phrase.lower() not in [h.lower() for h in group_hits]:
                    group_hits.append(phrase)

        if group_hits:
            pts = min(
                group["max_score"],
                group["weight"] + max(0, len(group_hits) - 1) * group["per_extra"],
            )
            score += pts
            matched_keywords.extend(group_hits)
            reasons.append({
                "category": group["category"],
                "detail": f"{group['reason']} Matched: {', '.join(group_hits[:5])}.",
                "points": pts,
                "severity": group["severity"],
            })

    # 2. Check for leetspeak obfuscation of high-risk words
    obfuscated_targets = ["otp", "kyc", "verify", "bank", "password", "blocked", "urgent", "lottery", "winner"]
    obf_hits = []
    for word in obfuscated_targets:
        if re.search(rf"\b{word}\b", normalized_text) and not re.search(rf"\b{word}\b", text, re.IGNORECASE):
            # Only flag if original text actually contains digits/symbols replacing letters
            for token in re.findall(r"[A-Za-z0-9@$]{3,}", text):
                if any(ch in "013457@$" for ch in token) and _normalize_leet(token) == word:
                    obf_hits.append(token)
    if obf_hits:
        obf_hits = _build_unique_list(obf_hits)
        score += 18
        matched_keywords.extend(obf_hits)
        reasons.append({
            "category": "Obfuscated Scam Keywords",
            "detail": f"Uses number/symbol substitutions ({', '.join(obf_hits)}) to bypass spam filters.",
            "points": 18,
            "severity": "danger",
        })

    # 3. Extract and analyze embedded URLs using the URL analyzer
    urls_found = extract_urls(text)
    url_results = []
    if urls_found:
        max_url_score = 0
        for u in urls_found[:5]:
            try:
                res = analyze_url(u)
                url_results.append({
                    "url": u,
                    "risk_score": res["risk_score"],
                    "risk_level": res["risk_level"],
                    "flags": res["flags"][:4],
                })
                max_url_score = max(max_url_score, res["risk_score"])
            except ValueError:
                url_results.append({
                    "url": u,
                    "risk_score": 15,
                    "risk_level": "Safe",
                    "flags": ["Unusual link format"],
                })

        if max_url_score >= 65:
            pts = 30
            sev = "danger"
            detail = f"Contains {len(urls_found)} link(s) including a HIGH-RISK URL (URL score: {max_url_score}/100)."
        elif max_url_score >= 30:
            pts = 20
            sev = "warning"
            detail = f"Contains {len(urls_found)} suspicious/shortened link(s) (URL score: {max_url_score}/100)."
        else:
            pts = 6
            sev = "warning"
            detail = f"Contains {len(urls_found)} embedded link(s). Confirm the sender before tapping."
        score += pts
        reasons.append({
            "category": "Embedded Links",
            "detail": detail,
            "points": pts,
            "severity": sev,
        })

    # 4. Detect excessive shouting (ALL CAPS) and punctuation spam
    alpha_chars = [c for c in text if c.isalpha()]
    if len(alpha_chars) >= 20:
        upper_ratio = sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)
        if upper_ratio >= 0.55:
            score += 10
            reasons.append({
                "category": "Aggressive Capitalization",
                "detail": f"Over {int(upper_ratio * 100)}% of letters are uppercase, a tactic used to create urgency or panic.",
                "points": 10,
                "severity": "warning",
            })

    excl_count = text.count("!")
    if excl_count >= 3:
        score += 8
        reasons.append({
            "category": "Excessive Punctuation",
            "detail": f"Contains {excl_count} exclamation marks, common in spam and high-pressure scam messages.",
            "points": 8,
            "severity": "warning",
        })

    # 5. Unverified mobile/phone number embedded with action cue
    phone_matches = re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}\b|\b1800[\-\s]?\d{3}[\-\s]?\d{3,4}\b", text)
    if phone_matches and re.search(r"\b(call|contact|whatsapp|reach|helpline|support|toll)\b", text, re.IGNORECASE):
        score += 12
        reasons.append({
            "category": "Embedded Callback Number",
            "detail": f"Asks you to contact {', '.join(phone_matches[:2])}. Scammers use fake customer care numbers.",
            "points": 12,
            "severity": "warning",
        })

    # Finalize rule score & blend optionally with Hybrid ML Classifier
    rule_score = _clamp_score(score)
    ml_info: dict[str, Any] = {"available": False}
    final_score = rule_score

    if use_ml:
        try:
            from ml_classifier import predict_scam_probability
            ml_info = predict_scam_probability(text)
            if ml_info.get("available"):
                ml_pct = float(ml_info.get("scam_probability_pct", 0.0))
                blended = 0.72 * rule_score + 0.28 * ml_pct
                # Protect clear verdicts from being downgraded/falsely escalated
                if rule_score >= 65:
                    final_score = _clamp_score(max(65, blended))
                elif rule_score <= 15 and ml_pct < 75:
                    final_score = _clamp_score(min(28, blended))
                else:
                    final_score = _clamp_score(blended)
        except Exception:
            ml_info = {"available": False}

    level = get_risk_level(final_score)
    matched_keywords = _build_unique_list(matched_keywords)

    # Sort reasons by point impact (highest first)
    reasons.sort(key=lambda r: r["points"], reverse=True)

    # Tailored safety recommendations
    if level == "High Risk":
        recommendations.extend([
            "Do NOT reply, click any links, call numbers listed in the message, or scan any QR codes.",
            "Never share your OTP, UPI PIN, CVV, password, Aadhaar, or PAN details over SMS or WhatsApp.",
            "Block and report the sender inside your messaging app immediately.",
            "If money was lost or banking details were shared, call the Cyber Crime Helpline (1930) or visit cybercrime.gov.in.",
        ])
    elif level == "Suspicious":
        recommendations.extend([
            "Verify the message directly using an official app or website—do not use links or phone numbers in the message.",
            "Be skeptical of unexpected rewards, cashback offers, or urgent account warnings.",
            "Ask a trusted friend, parent, or bank branch if you are unsure before taking action.",
        ])
    else:
        recommendations.extend([
            "No strong scam patterns were detected in this message.",
            "Continue to stay cautious with unknown senders requesting personal details, money, or clicks.",
        ])

    return {
        "scan_type": "Message",
        "channel": channel,
        "message": text,
        "risk_score": final_score,
        "rule_score": rule_score,
        "ml_analysis": ml_info,
        "risk_level": level,
        "risk_color": get_risk_color(level),
        "matched_keywords": matched_keywords,
        "urls_analyzed": url_results,
        "reasons": reasons,
        "flags": [r["category"] for r in reasons],
        "recommendations": recommendations,
        "disclaimer": DISCLAIMER_TEXT,
    }


# ---------------------------------------------------------------------------
# 3. Email Scam / Phishing Analyzer
# ---------------------------------------------------------------------------

def analyze_email(
    sender: str,
    subject: str,
    body: str,
    reply_to: str = "",
    trusted_domains: set[str] | None = None,
    trusted_emails: set[str] | None = None,
) -> dict[str, Any]:
    """
    Analyze email headers (sender, reply-to, subject) and body content for
    phishing indicators, brand spoofing, suspicious data requests, and links.
    """
    sender = (sender or "").strip()
    subject = (subject or "").strip()
    body = (body or "").strip()
    reply_to = (reply_to or "").strip()

    if not body and not subject:
        raise ValueError("Please enter at least the email subject or body content.")
    if len(body) < 10 and len(subject) < 5:
        raise ValueError("Please provide more email content for an accurate analysis.")

    score = 0
    reasons: list[dict[str, Any]] = []
    indicators: list[dict[str, str]] = []
    recommendations: list[str] = []

    def add_issue(category: str, detail: str, points: int, severity: str, group: str) -> None:
        nonlocal score
        score += points
        reasons.append({
            "category": category,
            "detail": detail,
            "points": points,
            "severity": severity,
        })
        indicators.append({
            "group": group,
            "title": category,
            "status": severity,
            "detail": detail,
        })

    def add_pass(group: str, title: str, detail: str) -> None:
        indicators.append({
            "group": group,
            "title": title,
            "status": "pass",
            "detail": detail,
        })

    # Extract email address from formats like "SBI Support <alert@fake.xyz>"
    sender_display = ""
    sender_email = sender
    angle_match = re.match(r"^(.*?)\s*<([^>]+)>$", sender)
    if angle_match:
        sender_display = angle_match.group(1).strip(' "\'')
        sender_email = angle_match.group(2).strip()

    email_regex = re.compile(r"^[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})$")

    # 1. Sender Email Checks
    if not sender_email:
        add_issue(
            "Missing Sender Address",
            "No sender email address was provided, so sender authenticity could not be verified.",
            8,
            "warning",
            "Sender Analysis",
        )
    else:
        match = email_regex.match(sender_email)
        if not match:
            add_issue(
                "Malformed Sender Email",
                f"Sender address '{sender_email}' does not match a valid email format.",
                18,
                "warning",
                "Sender Analysis",
            )
        else:
            local_part, sender_domain = sender_email.split("@", 1)
            sender_domain = sender_domain.lower()
            local_lower = local_part.lower()
            _, root_sender_domain, sender_tld = _extract_registered_domain(sender_domain)

            # Free webmail impersonating bank/official service
            official_org_words = [
                "bank", "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "rbi",
                "paypal", "amazon", "flipkart", "microsoft", "apple", "netflix",
                "paytm", "phonepe", "uidai", "aadhaar", "incometax", "gov",
                "security", "support", "helpdesk", "billing", "kyc", "official",
                "admin", "verify", "noreply", "no-reply", "hr-department",
            ]
            combined_sender_label = (sender_display + " " + local_lower).lower()

            if root_sender_domain in FREE_EMAIL_PROVIDERS:
                matched_org = [w for w in official_org_words if re.search(rf"\b{re.escape(w)}\b", combined_sender_label)]
                if matched_org:
                    add_issue(
                        "Free Email Impersonating Organization",
                        f"Uses free email service '{root_sender_domain}' while claiming official authority ({', '.join(matched_org[:3])}).",
                        30,
                        "danger",
                        "Sender Analysis",
                    )
                else:
                    add_pass(
                        "Sender Analysis",
                        "Free Email Provider",
                        f"Sent from personal provider '{root_sender_domain}'. Normal for individuals, unusual for major companies.",
                    )

            # Suspicious TLD on sender domain
            if sender_tld in SUSPICIOUS_TLDS:
                add_issue(
                    "Suspicious Sender Domain TLD",
                    f"Sender domain '{sender_domain}' uses high-risk TLD '{sender_tld}'.",
                    22,
                    "danger",
                    "Sender Analysis",
                )

            # Brand mismatch in sender domain
            spoofed_brand = None
            for brand, official_domains in POPULAR_BRANDS.items():
                if root_sender_domain in official_domains:
                    continue
                if brand in sender_display.lower().replace(" ", "") or (
                    brand in sender_domain.replace("-", "") and root_sender_domain not in FREE_EMAIL_PROVIDERS
                ):
                    spoofed_brand = (brand, official_domains[0])
                    break
            if spoofed_brand:
                add_issue(
                    "Sender Domain Impersonation",
                    f"Mentions '{spoofed_brand[0]}' but comes from '{sender_domain}' instead of official '{spoofed_brand[1]}'.",
                    28,
                    "danger",
                    "Sender Analysis",
                )

            # Excessively random digits/hyphens in sender local part
            digit_count = sum(1 for c in local_part if c.isdigit())
            if digit_count >= 5 or local_part.count("-") >= 3:
                add_issue(
                    "Auto-Generated Sender Name",
                    f"Sender local part '{local_part}' has unusual digits/hyphens often generated by spammers.",
                    10,
                    "warning",
                    "Sender Analysis",
                )

            # Reply-To mismatch
            if reply_to:
                rt_match = email_regex.match(reply_to)
                if rt_match:
                    rt_domain = rt_match.group(1).lower()
                    if rt_domain != sender_domain:
                        add_issue(
                            "Reply-To Domain Mismatch",
                            f"Sender is '{sender_domain}' but replies go to a different domain '{rt_domain}'.",
                            24,
                            "danger",
                            "Sender Analysis",
                        )
                else:
                    add_issue(
                        "Invalid Reply-To Address",
                        f"Reply-To address '{reply_to}' appears malformed.",
                        10,
                        "warning",
                        "Sender Analysis",
                    )

            if not any(i["group"] == "Sender Analysis" and i["status"] in ("warning", "danger") for i in indicators):
                add_pass(
                    "Sender Analysis",
                    "Sender Address Format OK",
                    f"No obvious spoofing indicators found in '{sender_email}'.",
                )

    # 2. Subject Line Analysis
    subj_hits = []
    for pat in EMAIL_SUBJECT_URGENCY_PATTERNS:
        m = re.search(pat, subject, re.IGNORECASE)
        if m:
            subj_hits.append(m.group(0))
    if subj_hits:
        pts = min(24, 12 + (len(subj_hits) - 1) * 5)
        sev = "danger" if len(subj_hits) >= 2 else "warning"
        add_issue(
            "Suspicious Subject Line",
            f"Subject uses alarmist/lure phrasing: {', '.join(_build_unique_list(subj_hits)[:4])}.",
            pts,
            sev,
            "Subject Line",
        )
    else:
        add_pass(
            "Subject Line",
            "No Alarmist Subject Triggers",
            "Subject line does not contain urgent phishing hooks.",
        )

    if len(subject) >= 12:
        subj_letters = [c for c in subject if c.isalpha()]
        if subj_letters and sum(1 for c in subj_letters if c.isupper()) / len(subj_letters) >= 0.7:
            add_issue(
                "ALL CAPS Subject Line",
                "Subject line is written mostly in uppercase letters to grab attention urgently.",
                8,
                "warning",
                "Subject Line",
            )

    # 3. Generic / Impersonal Greeting
    body_start = body[:120]
    if any(re.search(pat, body_start, re.IGNORECASE) for pat in EMAIL_GENERIC_GREETINGS):
        add_issue(
            "Generic Greeting",
            "Uses an impersonal greeting like 'Dear Customer' or 'Dear User' instead of your actual name.",
            10,
            "warning",
            "Body Content",
        )

    # 4. Suspicious Requests for Personal / Sensitive Information
    sensitive_hits = []
    for pat, label in EMAIL_SENSITIVE_INFO_PATTERNS:
        if re.search(pat, body, re.IGNORECASE):
            sensitive_hits.append(label)
    if sensitive_hits:
        pts = min(38, 22 + (len(sensitive_hits) - 1) * 7)
        add_issue(
            "Personal Information Request",
            f"Requests or references sensitive data: {', '.join(sensitive_hits[:5])}.",
            pts,
            "danger",
            "Sensitive Data",
        )
    else:
        add_pass(
            "Sensitive Data",
            "No Direct Credential Requests",
            "Did not detect requests for passwords, OTPs, card details, or government IDs.",
        )

    # 5. Attachment / Macro Lures
    attach_hits = []
    for pat in EMAIL_ATTACHMENT_PATTERNS:
        m = re.search(pat, body, re.IGNORECASE)
        if m:
            attach_hits.append(m.group(0))
    if attach_hits:
        add_issue(
            "Risky Attachment Prompt",
            f"Encourages opening/enabling potentially risky attachments: {', '.join(_build_unique_list(attach_hits)[:3])}.",
            18,
            "danger",
            "Attachments",
        )

    # 6. Advance-Fee / Wire / Gift Card / Lottery Scams
    fee_hits = []
    for pat in EMAIL_ADVANCE_FEE_PATTERNS:
        m = re.search(pat, body, re.IGNORECASE)
        if m:
            fee_hits.append(m.group(0))
    if fee_hits:
        add_issue(
            "Financial / Advance-Fee Scam Pattern",
            f"Contains classic money-transfer/lottery bait phrases: {', '.join(_build_unique_list(fee_hits)[:4])}.",
            24,
            "danger",
            "Body Content",
        )

    # 7. Urgency & Threat Language inside email body
    urgency_matches = []
    for group in MESSAGE_RULE_GROUPS:
        if group["category"] in ("Urgency & Panic Language", "Threat, Legal & Digital Arrest Intimidation"):
            for pat in group["patterns"]:
                m = re.search(pat, body, re.IGNORECASE)
                if m:
                    urgency_matches.append(m.group(0))
    if urgency_matches:
        unique_u = _build_unique_list(urgency_matches)
        pts = min(24, 12 + (len(unique_u) - 1) * 4)
        add_issue(
            "Urgency / Threat Pressure",
            f"Pressures immediate compliance using phrases like: {', '.join(unique_u[:4])}.",
            pts,
            "warning",
            "Body Content",
        )

    # 8. Embedded URLs inside email body
    full_email_text = f"{subject}\n{body}"
    urls_found = extract_urls(full_email_text)
    url_results = []
    if urls_found:
        max_url_score = 0
        for u in urls_found[:5]:
            try:
                u_res = analyze_url(u)
                url_results.append({
                    "url": u,
                    "risk_score": u_res["risk_score"],
                    "risk_level": u_res["risk_level"],
                    "flags": u_res["flags"][:4],
                })
                max_url_score = max(max_url_score, u_res["risk_score"])
            except ValueError:
                url_results.append({
                    "url": u,
                    "risk_score": 15,
                    "risk_level": "Safe",
                    "flags": ["Unusual link"],
                })

        if max_url_score >= 65:
            add_issue(
                "High-Risk Embedded Link",
                f"Contains {len(urls_found)} link(s) with at least one HIGH-RISK phishing URL (score: {max_url_score}/100).",
                30,
                "danger",
                "Embedded Links",
            )
        elif max_url_score >= 30:
            add_issue(
                "Suspicious Embedded Link",
                f"Contains {len(urls_found)} link(s) with suspicious characteristics (score: {max_url_score}/100).",
                18,
                "warning",
                "Embedded Links",
            )
        else:
            add_pass(
                "Embedded Links",
                "Links Checked",
                f"Scanned {len(urls_found)} embedded link(s); no high-risk URL flags found.",
            )
    else:
        add_pass(
            "Embedded Links",
            "No Links Found",
            "Email body does not contain external hyperlinks.",
        )

    # Check user's personal trusted allowlist
    trusted_match = False
    if sender_email and (trusted_domains or trusted_emails):
        em_lower = sender_email.lower()
        dom_lower = em_lower.split("@", 1)[1] if "@" in em_lower else ""
        _, root_em_dom, _ = _extract_registered_domain(dom_lower) if dom_lower else ("", "", "")
        td_set = {d.strip().lower().lstrip(".") for d in (trusted_domains or set()) if d.strip()}
        te_set = {e.strip().lower() for e in (trusted_emails or set()) if e.strip()}
        if em_lower in te_set or dom_lower in td_set or root_em_dom in td_set:
            trusted_match = True
            score = max(0, score - 35)
            add_pass(
                "Trusted Allowlist",
                "Allowlisted Sender",
                f"Sender '{sender_email}' matched your trusted allowlist (risk score reduced by 35).",
            )

    # Finalize score & recommendations
    final_score = _clamp_score(score)
    level = get_risk_level(final_score)
    reasons.sort(key=lambda r: r["points"], reverse=True)

    if level == "High Risk":
        recommendations.extend([
            "Do NOT reply to this email, click any links, or open attachments.",
            "Mark this message as Spam / Phishing in your email client.",
            "Verify the claim by logging in directly through the organization's official website.",
            "Never email passwords, OTPs, CVVs, or copies of Aadhaar/PAN documents.",
        ])
    elif level == "Suspicious":
        recommendations.extend([
            "Double-check the sender's exact email domain and Reply-To address.",
            "Hover over links (without clicking) to inspect the real destination URL.",
            "Confirm urgent financial or account requests via an official phone number.",
        ])
    else:
        recommendations.extend([
            "No major phishing indicators were detected in the provided email fields.",
            "Be cautious if the sender unexpectedly asks for files, credentials, or payments later.",
        ])

    return {
        "scan_type": "Email",
        "sender": sender or "(not provided)",
        "reply_to": reply_to or "(not provided)",
        "subject": subject or "(no subject)",
        "body": body,
        "risk_score": final_score,
        "risk_level": level,
        "risk_color": get_risk_color(level),
        "sensitive_requests": sensitive_hits,
        "urls_analyzed": url_results,
        "indicators": indicators,
        "reasons": reasons,
        "flags": [r["category"] for r in reasons],
        "recommendations": recommendations,
        "trusted_match": trusted_match,
        "disclaimer": DISCLAIMER_TEXT,
    }
