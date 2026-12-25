"""
media_scanner.py
----------------
Advanced scanning utilities:
1. QR Code & UPI Payment URI payload analyzer (works 100% offline).
2. Optional image QR decoding (cv2 / pyzbar) and OCR (pytesseract) when installed.
3. SSRF-safe short URL expander (requests HEAD only, private IP blocked).
4. Optional online Threat Intel hook (Google Safe Browsing / VirusTotal via env vars).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import requests

from detector import (
    DISCLAIMER_TEXT,
    analyze_message,
    analyze_url,
    get_risk_color,
    get_risk_level,
)

# Check optional native library availability
def get_media_capabilities() -> dict[str, bool]:
    caps = {"pillow": False, "opencv_qr": False, "pyzbar_qr": False, "ocr_tesseract": False}
    for key, mod in [
        ("pillow", "PIL"),
        ("opencv_qr", "cv2"),
        ("pyzbar_qr", "pyzbar"),
        ("ocr_tesseract", "pytesseract"),
    ]:
        try:
            __import__(mod)
            caps[key] = True
        except Exception:
            caps[key] = False
    return caps


def extract_from_image_bytes(image_bytes: bytes, filename: str = "") -> dict[str, Any]:
    """Attempt QR decoding and/or OCR on uploaded image bytes gracefully."""
    caps = get_media_capabilities()
    qr_texts: list[str] = []
    ocr_text = ""
    warnings: list[str] = []

    if not caps["pillow"]:
        return {
            "qr_texts": [],
            "ocr_text": "",
            "warnings": ["Pillow is not installed. Paste the QR text or message manually."],
            "capabilities": caps,
        }

    import io
    from PIL import Image

    try:
        img = Image.open(io.BytesIO(image_bytes))
        img_info = {"format": img.format, "size": f"{img.width}x{img.height}", "mode": img.mode}
    except Exception:
        raise ValueError("Uploaded file is not a valid image (use PNG, JPG, or WEBP).")

    # Try pyzbar if available
    if caps["pyzbar_qr"]:
        try:
            from pyzbar.pyzbar import decode as zbar_decode
            for decoded in zbar_decode(img):
                val = decoded.data.decode("utf-8", errors="ignore").strip()
                if val and val not in qr_texts:
                    qr_texts.append(val)
        except Exception:
            warnings.append("QR decoding via pyzbar failed on this image.")

    # Try OpenCV QRCodeDetector if available and nothing decoded yet
    if not qr_texts and caps["opencv_qr"]:
        try:
            import cv2
            import numpy as np
            arr = np.array(img.convert("RGB"))
            detector = cv2.QRCodeDetector()
            val, _, _ = detector.detectAndDecode(arr)
            if val and val.strip():
                qr_texts.append(val.strip())
        except Exception:
            warnings.append("QR decoding via OpenCV failed on this image.")

    # Try Tesseract OCR if available
    if caps["ocr_tesseract"]:
        try:
            import pytesseract
            ocr_text = pytesseract.image_to_string(img).strip()
        except Exception:
            warnings.append("OCR via Tesseract failed (ensure Tesseract binary is installed).")

    if not caps["opencv_qr"] and not caps["pyzbar_qr"] and not caps["ocr_tesseract"]:
        warnings.append(
            "Optional image decoders (opencv-python / pyzbar / pytesseract) are not installed "
            "in this environment. Paste the QR/UPI text or screenshot text below to analyze it instantly."
        )

    return {
        "image_info": img_info,
        "filename": filename,
        "qr_texts": qr_texts,
        "ocr_text": ocr_text,
        "warnings": warnings,
        "capabilities": caps,
    }


def analyze_qr_payload(payload: str, trusted_domains: set[str] | None = None) -> dict[str, Any]:
    """
    Analyze a decoded QR code payload or pasted UPI URI:
    - If it starts with upi://pay, inspect payment fields carefully.
    - If it looks like a URL, analyze via analyze_url().
    - Otherwise inspect via analyze_message().
    """
    raw = (payload or "").strip()
    if not raw:
        raise ValueError("Please enter a QR payload, UPI URI, or upload a QR image.")

    if raw.lower().startswith("upi://"):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        pa = (qs.get("pa", [""])[0] or "").strip()
        pn = (qs.get("pn", [""])[0] or "").strip()
        am = (qs.get("am", [""])[0] or "").strip()
        tn = (qs.get("tn", [""])[0] or "").strip()
        mc = (qs.get("mc", [""])[0] or "").strip()

        score = 18  # QR payments always merit careful review before entering PIN
        reasons: list[dict[str, Any]] = [
            {
                "category": "UPI Payment QR Code",
                "detail": "Scanning this QR opens a payment request. Entering your UPI PIN always DEDUCTS money — never receives it.",
                "points": 18,
                "severity": "warning",
            }
        ]

        if am:
            try:
                amount = float(am)
                if amount >= 10000:
                    score += 24
                    reasons.append(
                        {
                            "category": "High Pre-Filled Amount",
                            "detail": f"Contains a large pre-filled payment amount (Rs. {amount:,.2f}). Scammers lock high amounts into fake QR codes.",
                            "points": 24,
                            "severity": "danger",
                        }
                    )
                elif amount > 0:
                    score += 10
                    reasons.append(
                        {
                            "category": "Pre-Filled Payment Amount",
                            "detail": f"Specifies Rs. {amount:,.2f}. Verify the exact recipient and amount before paying.",
                            "points": 10,
                            "severity": "warning",
                        }
                    )
            except ValueError:
                pass

        suspicious_note_re = re.compile(
            r"\b(refund|cashback|reward|prize|lottery|kyc|receive|claim|bonus|verify|unblock|fine|challan|arrest|fee)\b",
            re.IGNORECASE,
        )
        combined_text = f"{pn} {tn} {pa}"
        hits = suspicious_note_re.findall(combined_text)
        if hits:
            unique_hits = sorted(set(h.lower() for h in hits))
            pts = min(38, 22 + (len(unique_hits) - 1) * 6)
            score += pts
            reasons.append(
                {
                    "category": "Deceptive Refund / Lure Terms in UPI QR",
                    "detail": f"Contains scam-associated keywords ({', '.join(unique_hits)}). You NEVER pay to receive a refund or cashback.",
                    "points": pts,
                    "severity": "danger",
                }
            )

        if not pa or "@" not in pa:
            score += 22
            reasons.append(
                {
                    "category": "Malformed Payee VPA",
                    "detail": f"UPI ID '{pa or '(missing)'}' looks invalid or incomplete.",
                    "points": 22,
                    "severity": "danger",
                }
            )

        if not mc:
            score += 8
            reasons.append(
                {
                    "category": "Personal (Non-Merchant) Handle",
                    "detail": "No merchant category code (mc) present — likely an individual account rather than a verified business.",
                    "points": 8,
                    "severity": "warning",
                }
            )

        final_score = max(0, min(100, int(round(score))))
        level = get_risk_level(final_score)
        recs = [
            "Remember: you NEVER scan a QR code or enter your UPI PIN to RECEIVE money or refunds.",
            f"Confirm the real payee name ('{pn or 'Unknown'}') and UPI ID ('{pa or 'Missing'}') before authorizing.",
        ]
        if level == "High Risk":
            recs.insert(0, "Do NOT authorize this UPI transaction. Report the sender to 1930 or cybercrime.gov.in.")

        return {
            "scan_type": "QR/UPI",
            "payload": raw,
            "payload_kind": "UPI Payment URI",
            "risk_score": final_score,
            "risk_level": level,
            "risk_color": get_risk_color(level),
            "parsed": {
                "payee_vpa": pa or "(missing)",
                "payee_name": pn or "(not provided)",
                "amount": f"Rs. {am}" if am else "(user enters)",
                "note": tn or "(none)",
                "merchant_code": mc or "(personal / none)",
            },
            "reasons": sorted(reasons, key=lambda r: r["points"], reverse=True),
            "flags": [r["category"] for r in reasons],
            "recommendations": recs,
            "disclaimer": DISCLAIMER_TEXT,
        }

    # URL payload inside QR
    if re.match(r"^(https?://|www\.|javascript:|data:|vbscript:)", raw, re.IGNORECASE) or (
        " " not in raw and "." in raw
    ):
        try:
            url_res = analyze_url(raw, trusted_domains=trusted_domains)
            url_res["scan_type"] = "QR/UPI"
            url_res["payload_kind"] = "URL inside QR Code"
            url_res["payload"] = raw
            return url_res
        except ValueError:
            pass

    # Fallback: treat as text message (e.g., OCR screenshot text)
    msg_res = analyze_message(raw, channel="QR / Screenshot")
    msg_res["scan_type"] = "QR/UPI"
    msg_res["payload_kind"] = "Text / Screenshot Content"
    msg_res["payload"] = raw
    return msg_res


# ---------------------------------------------------------------------------
# SSRF-Safe Short URL Expander (Opt-In Online Check)
# ---------------------------------------------------------------------------

def _is_public_hostname(hostname: str) -> bool:
    """Block loopback, private, link-local, multicast, and reserved IP targets (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            ):
                return False
        return bool(infos)
    except Exception:
        return False


def expand_short_url(url: str, max_hops: int = 5, timeout: float = 4.0) -> dict[str, Any]:
    """
    Safely follow HTTP redirects using HEAD requests only (no body download)
    to reveal the final destination URL of a shortened link.
    """
    current = url.strip()
    if not re.match(r"^https?://", current, re.IGNORECASE):
        current = "http://" + current

    chain = [current]
    try:
        for _ in range(max_hops):
            parsed = urlparse(current)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                break
            if not _is_public_hostname(parsed.hostname):
                return {
                    "expanded": False,
                    "error": "Blocked non-public/private host for SSRF safety.",
                    "final_url": current,
                    "chain": chain,
                }
            resp = requests.head(
                current,
                allow_redirects=False,
                timeout=timeout,
                headers={"User-Agent": "ShieldGuard-SafeExpander/1.0"},
            )
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                if not loc:
                    break
                next_url = urljoin(current, loc)
                if next_url in chain:
                    break
                chain.append(next_url)
                current = next_url
            else:
                break
        return {
            "expanded": len(chain) > 1,
            "final_url": current,
            "hops": len(chain) - 1,
            "chain": chain,
        }
    except requests.RequestException as exc:
        return {
            "expanded": False,
            "error": f"Could not expand URL online: {exc.__class__.__name__}",
            "final_url": current,
            "chain": chain,
        }


# ---------------------------------------------------------------------------
# Optional Online Threat Intel Hook (Graceful Offline Fallback)
# ---------------------------------------------------------------------------

def check_threat_intel(url: str) -> dict[str, Any]:
    """
    Query Google Safe Browsing API if GOOGLE_SAFE_BROWSING_KEY env var is set.
    Gracefully reports offline mode when no API key is configured.
    """
    gsb_key = os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "").strip()
    if not gsb_key:
        return {
            "checked": False,
            "provider": "None (Offline Mode)",
            "flagged": False,
            "detail": "Set GOOGLE_SAFE_BROWSING_KEY environment variable to enable live threat-intel lookups.",
        }

    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}"
        payload = {
            "client": {"clientId": "shieldguard", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        resp = requests.post(endpoint, json=payload, timeout=5)
        resp.raise_for_status()
        matches = resp.json().get("matches", [])
        if matches:
            threat_types = sorted(set(m.get("threatType", "THREAT") for m in matches))
            return {
                "checked": True,
                "provider": "Google Safe Browsing",
                "flagged": True,
                "detail": f"Flagged for: {', '.join(threat_types)}",
            }
        return {
            "checked": True,
            "provider": "Google Safe Browsing",
            "flagged": False,
            "detail": "No threat match found in Google Safe Browsing.",
        }
    except Exception as exc:
        return {
            "checked": False,
            "provider": "Google Safe Browsing",
            "flagged": False,
            "detail": f"Live lookup unavailable ({exc.__class__.__name__}).",
        }
