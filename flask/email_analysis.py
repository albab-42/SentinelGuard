"""Email analysis for SentinelGuard: content model + header (metadata) checks.

Everything here is a pure function of the message, so it can be tested without Gmail.
* Content: TF-IDF + Logistic Regression model (flask/models/email_model.joblib),
  trained by backend/email_model/train_email_model.py. Output = P(spam/phishing).
* Headers: SPF / DKIM / DMARC results that the receiving mail server recorded, sender
  display-name spoofing, and matches against known-bad senders in the local database.
"""
import base64
import html as html_lib
import os
import re
from email.utils import parseaddr

import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EMAIL_MODEL_PATH = os.path.join(BASE_DIR, "models", "email_model.joblib")
SPAM_THRESHOLD = 0.5          # P(spam) >= 0.5 -> flagged (label 1 = spam in training data)
MAX_BODY_CHARS = 20000

# Free-mail domains: sharing one of these with a known-bad sender proves nothing.
FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "msn.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com",
    "yandex.com", "mail.com", "zoho.com",
}


# ------------------------------------------------------------------ model
def load_email_model(path=EMAIL_MODEL_PATH):
    # joblib uses pickle: only load the model file produced by this project's training script.
    return joblib.load(path)


def spam_probability(model, text):
    """Probability (0..1) that the text is spam/phishing."""
    return float(model.predict_proba([text or ""])[0][1])


def model_input(subject, body):
    # Training rows look like "Subject: <subject> <body>", so mirror that format.
    return f"Subject: {subject or ''} {body or ''}".strip()


# ------------------------------------------------------------------ Gmail body extraction
def _b64url_decode(data):
    if not data:
        return ""
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")


def html_to_text(markup):
    markup = re.sub(r"(?is)<(script|style|head).*?>.*?</\1>", " ", markup or "")
    markup = re.sub(r"(?s)<[^>]+>", " ", markup)
    return re.sub(r"\s+", " ", html_lib.unescape(markup)).strip()


def extract_gmail_body(payload):
    """Return the plain-text body of a Gmail API message payload (format='full')."""
    plain, html_parts = [], []

    def walk(part):
        mime = (part.get("mimeType") or "").lower()
        data = (part.get("body") or {}).get("data")
        if data and mime == "text/plain":
            plain.append(_b64url_decode(data))
        elif data and mime == "text/html":
            html_parts.append(_b64url_decode(data))
        for child in part.get("parts") or []:
            walk(child)

    walk(payload or {})
    if plain:
        text = "\n".join(plain)
    else:
        text = html_to_text("\n".join(html_parts))
    return re.sub(r"\s+", " ", text).strip()[:MAX_BODY_CHARS]


# ------------------------------------------------------------------ header checks
def sender_address(from_header):
    name, addr = parseaddr(from_header or "")
    return name.strip(), addr.strip().lower()


def domain_of(address):
    return address.rsplit("@", 1)[-1].lower() if address and "@" in address else ""


def _auth_result(auth_header, mechanism):
    match = re.search(rf"\b{mechanism}=(\w+)", auth_header or "", re.IGNORECASE)
    return match.group(1).lower() if match else None


def analyze_headers(headers, known_bad_records=()):
    """headers: dict of header name (any case) -> value. Returns verdict, score, reasons."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    auth = h.get("authentication-results") or h.get("arc-authentication-results") or ""
    spf = _auth_result(auth, "spf")
    if spf is None and h.get("received-spf"):
        spf = (h["received-spf"].split() or ["none"])[0].lower()
    dkim = _auth_result(auth, "dkim")
    dmarc = _auth_result(auth, "dmarc")

    display_name, from_addr = sender_address(h.get("from"))
    from_domain = domain_of(from_addr)
    _, return_addr = sender_address(h.get("return-path"))

    score, reasons = 0, []
    if dmarc == "fail":
        score += 50; reasons.append("DMARC check failed (sender domain could not be verified)")
    if spf in ("fail", "softfail"):
        score += 25; reasons.append(f"SPF {spf}: sending server is not authorised for this domain")
    if dkim == "fail":
        score += 25; reasons.append("DKIM signature failed")
    embedded = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", display_name)
    if embedded and embedded[0].lower() != from_addr:
        score += 30; reasons.append(f"Display name shows '{embedded[0]}' but the real sender is '{from_addr}'")

    # Known-bad senders (seeded with seed_metadata.py)
    bad_addresses, bad_domains = set(), set()
    for rec in known_bad_records:
        for field in ("from", "return_path"):
            _, addr = sender_address(rec.get(field))
            if addr:
                bad_addresses.add(addr)
                if domain_of(addr) not in FREEMAIL_DOMAINS:
                    bad_domains.add(domain_of(addr))
    if from_addr and from_addr in bad_addresses:
        score += 60; reasons.append("Sender address appears in the known-bad sender list")
    elif from_domain and from_domain in bad_domains:
        score += 30; reasons.append(f"Sender domain '{from_domain}' appears in the known-bad sender list")
    if return_addr and return_addr in bad_addresses and return_addr != from_addr:
        score += 30; reasons.append("Return-Path address appears in the known-bad sender list")

    score = min(score, 100)
    verdict = "phishing" if score >= 50 else ("suspicious" if score > 0 else "clean")
    if not reasons:
        reasons.append("No header problems found")
    return {
        "verdict": verdict, "score": score, "reasons": reasons,
        "spf": spf or "none", "dkim": dkim or "none", "dmarc": dmarc or "none",
        "from_address": from_addr, "from_domain": from_domain,
    }
