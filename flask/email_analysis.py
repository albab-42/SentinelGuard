"""Email analysis for SentinelGuard: content model + header (metadata) checks.

Everything here is a pure function of the message, so it can be tested without Gmail.
* Content: TF-IDF + Logistic Regression model (flask/models/email_model.joblib),
  trained by backend/email_model/train_email_model.py. Output = P(spam/phishing).
* Headers: SPF / DKIM / DMARC results that the receiving mail server recorded, sender
  display-name spoofing, and matches against known-bad senders in the local database.
"""
import base64
import email
import email.policy
import json
import html as html_lib
import os
import re
from email.utils import parseaddr

import joblib

import url_analysis

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EMAIL_MODEL_PATH = os.path.join(BASE_DIR, "models", "email_model.joblib")
EMAIL_METRICS_PATH = os.path.join(BASE_DIR, "models", "email_model_metrics.json")
DEFAULT_THRESHOLD = 0.5
SPAM_THRESHOLD = DEFAULT_THRESHOLD   # replaced by the trained threshold when the model is loaded
MAX_BODY_CHARS = 20000

# Free-mail domains: sharing one of these with a known-bad sender proves nothing.
FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "msn.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com",
    "yandex.com", "mail.com", "zoho.com",
}

# Words that only identify WHICH training corpus an email came from (mailbox owners, list names).
# Ignored by the model so it cannot learn "mentions Enron -> safe" instead of real content.
CORPUS_STOP_WORDS = [
    "enron", "vince", "kaminski", "ect", "hou", "jose", "nazario", "monkey", "spamassassin",
    "exmh", "ilug", "razor", "sourceforge", "listinfo", "mailman", "xent", "zzzz", "freshrpms",
    "fork", "linux", "ie", "escapenumber", "escapelong",
]


# ------------------------------------------------------------------ model
def load_email_model(path=EMAIL_MODEL_PATH):
    """Load the trained pipeline and its decision threshold (chosen during training)."""
    global SPAM_THRESHOLD
    # joblib uses pickle: only load the model file produced by this project's training script.
    model = joblib.load(path)
    SPAM_THRESHOLD = DEFAULT_THRESHOLD
    metrics_path = os.path.join(os.path.dirname(path), "email_model_metrics.json")
    try:
        with open(metrics_path, encoding="utf-8") as fh:
            SPAM_THRESHOLD = float(json.load(fh).get("threshold", DEFAULT_THRESHOLD))
    except (OSError, ValueError):
        pass
    return model


_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_IP_URL_RE = re.compile(r"(?i)\bhttps?://\d{1,3}(?:\.\d{1,3}){3}")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_NUM_RE = re.compile(r"\d+")


def normalise_text(text):
    """Same cleaning for training and live use: lower-case, links/addresses/numbers -> tokens."""
    text = (text or "")[:MAX_BODY_CHARS]
    text = _IP_URL_RE.sub(" ipurltoken ", text)
    text = _URL_RE.sub(" urltoken ", text)
    text = _EMAIL_RE.sub(" emailtoken ", text)
    text = _NUM_RE.sub(" numtoken ", text.lower())
    return re.sub(r"\s+", " ", text).strip()


def spam_probability(model, text):
    """Probability (0..1) that the text is spam/phishing."""
    return float(model.predict_proba([normalise_text(text)])[0][1])


def top_terms(model, text, n=5):
    """Words in this text that pushed the content model most towards 'phishing/spam'."""
    try:
        vec, clf = model.named_steps["tfidf"], model.named_steps["clf"]
        row = vec.transform([normalise_text(text)])
        names = vec.get_feature_names_out()
        weights = clf.coef_[0]
        contrib = sorted(((row[0, j] * weights[j], names[j]) for j in row.indices), reverse=True)
        return [term for score, term in contrib[:n] if score > 0 and "token" not in term]
    except Exception:
        return []


def model_input(subject, body):
    return f"{subject or ''} {body or ''}".strip()


# ------------------------------------------------------------------ raw (RFC 822) messages
def extract_message_text(raw_bytes):
    """(subject, body) from a raw email - used for training corpora and non-Gmail providers."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    try:
        subject = str(msg.get("Subject") or "")
    except Exception:
        subject = ""
    plain, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("latin-1", errors="replace")
        (plain if ctype == "text/plain" else html_parts).append(content)
    text = "\n".join(plain) if plain else html_to_text("\n".join(html_parts))
    return subject, re.sub(r"\s+", " ", text).strip()[:MAX_BODY_CHARS]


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


def extract_gmail_links(payload, limit=50):
    """All http(s) links in a Gmail message, including href targets hidden behind link text."""
    texts = []

    def walk(part):
        mime = (part.get("mimeType") or "").lower()
        data = (part.get("body") or {}).get("data")
        if data and mime in ("text/plain", "text/html"):
            texts.append(html_lib.unescape(_b64url_decode(data)))
        for child in part.get("parts") or []:
            walk(child)

    walk(payload or {})
    return url_analysis.extract_links(*texts, limit=limit)


# ------------------------------------------------------------------ header checks
def sender_address(from_header):
    name, addr = parseaddr(from_header or "")
    return name.strip(), addr.strip().lower()


def domain_of(address):
    return address.rsplit("@", 1)[-1].lower() if address and "@" in address else ""


def _auth_result(auth_header, mechanism):
    match = re.search(rf"\b{mechanism}=(\w+)", auth_header or "", re.IGNORECASE)
    return match.group(1).lower() if match else None


def _dkim_domain(auth_header):
    match = re.search(r"\bdkim=pass\b[^;]*?header\.(?:d=|i=@?)([\w.-]+)", auth_header or "", re.IGNORECASE)
    return match.group(1).lower() if match else ""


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

    # Verified sender: the receiving server confirmed the From domain (DMARC pass), or a valid DKIM
    # signature belongs to the same organisation as the From address.
    from_org = url_analysis.registrable_domain(from_domain)
    sender_verified = bool(from_domain) and score == 0 and (
        dmarc == "pass" or (dkim == "pass" and url_analysis.registrable_domain(_dkim_domain(auth)) == from_org))

    score = min(score, 100)
    verdict = "phishing" if score >= 50 else ("suspicious" if score > 0 else "clean")
    if not reasons:
        reasons.append("No header problems found")
    return {
        "verdict": verdict, "score": score, "reasons": reasons,
        "spf": spf or "none", "dkim": dkim or "none", "dmarc": dmarc or "none",
        "from_address": from_addr, "from_domain": from_domain,
        "sender_verified": sender_verified, "sender_org": from_org,
    }
