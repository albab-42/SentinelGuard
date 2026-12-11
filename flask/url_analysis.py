"""Lexical URL model: estimates from the address alone whether a URL is malicious (phishing/malware).

Trained by backend/url_model/train_url_model.py. Character 3-5-grams (hashed) + Logistic Regression.
It never visits the URL - it only looks at the text of the address, so it is fast and private.
"""
import json
import os
import re
from urllib.parse import urlsplit

import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
URL_MODEL_PATH = os.path.join(BASE_DIR, "models", "url_model.joblib")
DEFAULT_THRESHOLD = 0.5
URL_THRESHOLD = DEFAULT_THRESHOLD   # replaced by the trained threshold when the model is loaded
MAX_URL_CHARS = 2048

# Second-level labels under which registrations happen (example.co.uk, example.com.pk, ...)
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "gob", "nic", "or", "ne", "go", "mil", "sch", "ltd", "plc"}


def load_url_model(path=URL_MODEL_PATH):
    global URL_THRESHOLD
    model = joblib.load(path)   # pickle-based: only load the file produced by this project's training script
    URL_THRESHOLD = DEFAULT_THRESHOLD
    try:
        with open(os.path.join(os.path.dirname(path), "url_model_metrics.json"), encoding="utf-8") as fh:
            URL_THRESHOLD = float(json.load(fh).get("threshold", DEFAULT_THRESHOLD))
    except (OSError, ValueError):
        pass
    return model


def normalise_url(url):
    """Remove scheme and leading 'www.', lower-case the host, make sure there is a path.

    (The training data never has a scheme or 'www.' on legitimate URLs; removing them everywhere stops
    the model from learning that formatting difference instead of real signs of a malicious address.)
    """
    url = (url or "").strip()[:MAX_URL_CHARS]
    url = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", url)
    host, sep, rest = url.partition("/")
    host = host.split("@")[-1] if "@" in host else host   # credentials part is shown to the model separately
    host = re.sub(r"^www\d*\.", "", host.lower())
    prefix = "userinfo@" if "@" in url.partition("/")[0] else ""
    return prefix + host + "/" + rest


def hostname(url):
    url = (url or "").strip()
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url):
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def registrable_domain(host):
    """Approximate 'organisation' domain: mail.google.com -> google.com, a.b.example.co.uk -> example.co.uk."""
    host = (host or "").lower().rstrip(".")
    if not host or re.fullmatch(r"[\d.]+|\[.*\]", host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in _SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def url_probabilities(model, urls):
    if not urls:
        return []
    return [float(p) for p in model.predict_proba([normalise_url(u) for u in urls])[:, 1]]


def url_probability(model, url):
    return url_probabilities(model, [url])[0]


_LINK_RE = re.compile(r"""(?i)\bhttps?://[^\s"'<>()\[\]{}]+""")


def extract_links(*texts, limit=50):
    """Unique http(s) links found in plain text or HTML (href values included)."""
    seen, out = set(), []
    for text in texts:
        for match in _LINK_RE.findall(text or ""):
            link = match.rstrip(".,;:!?'\"")
            if link not in seen:
                seen.add(link)
                out.append(link)
                if len(out) >= limit:
                    return out
    return out


# ------------------------------------------------------------------ reputation
# Well-known organisations whose OWN addresses should not be flagged from text alone (the training
# data contains phishing hosted on some of them, e.g. Google Docs, which makes the model over-react).
TRUSTED_DOMAINS = {
    "google.com", "gmail.com", "youtube.com", "googleusercontent.com", "gstatic.com", "googleapis.com",
    "microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "bing.com", "office365.com",
    "apple.com", "icloud.com", "amazon.com", "amazon.co.uk", "aws.amazon.com", "github.com", "githubusercontent.com",
    "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com", "x.com", "twitter.com", "reddit.com",
    "wikipedia.org", "stackoverflow.com", "paypal.com", "netflix.com", "spotify.com", "zoom.us", "slack.com",
    "dropbox.com", "adobe.com", "yahoo.com", "cloudflare.com", "mozilla.org", "python.org", "nu.edu.pk",
}
# ...except hosts/paths where ANYONE can publish content - attackers use these, so they stay checked.
USER_CONTENT_HOSTS = {
    "sites.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com", "script.google.com",
    "drive.google.com", "forms.gle", "1drv.ms", "onedrive.live.com", "sharepoint.com", "dropboxusercontent.com",
    "raw.githubusercontent.com", "gist.github.com", "s3.amazonaws.com",
}
USER_CONTENT_PATHS = ("docs.google.com/forms",)
USER_CONTENT_SUFFIXES = (".web.app", ".firebaseapp.com", ".github.io", ".blogspot.com", ".wixsite.com",
                         ".weebly.com", ".000webhostapp.com", ".netlify.app", ".vercel.app", ".pages.dev",
                         ".sharepoint.com", ".glitch.me", ".repl.co", ".ngrok.io", ".ngrok-free.app")


def is_trusted(url):
    host = hostname(url)
    if not host or host in USER_CONTENT_HOSTS or host.endswith(USER_CONTENT_SUFFIXES):
        return False
    if any(p in normalise_url(url) for p in USER_CONTENT_PATHS):
        return False
    return registrable_domain(host) in TRUSTED_DOMAINS


def assess_urls(model, urls):
    """[{url, probability, verdict: 'trusted'|'malicious'|'ok', reason}] for each URL."""
    probs = url_probabilities(model, urls) if model is not None else [None] * len(urls)
    out = []
    for url, p in zip(urls, probs):
        if is_trusted(url):
            out.append({"url": url, "probability": p, "verdict": "trusted",
                        "reason": f"Well-known site ({registrable_domain(hostname(url))})"})
        elif p is not None and p >= URL_THRESHOLD:
            out.append({"url": url, "probability": p, "verdict": "malicious",
                        "reason": f"Address looks malicious ({p:.0%})"})
        else:
            out.append({"url": url, "probability": p, "verdict": "ok", "reason": "No warning signs in the address"})
    return out
