"""Outlook / Microsoft 365 provider (Microsoft identity platform OAuth 2.0 + Microsoft Graph, read-only).

Setup (one time): register an app in the Azure portal and put its values in flask/.env:
    MS_CLIENT_ID=<Application (client) ID>
    MS_CLIENT_SECRET=<client secret value>          (for a "Web" platform registration)
    MS_TENANT=common                                 (optional; 'common' = work, school and personal accounts)
Redirect URI to register:  http://localhost:5000/oauth2callback
Permissions (delegated):   Mail.Read, User.Read, offline_access

Uses the authorisation-code flow with PKCE. Only plain HTTPS calls (requests) - no extra library.
Tokens are stored by the app in the local database; the client secret stays in .env.
"""
import base64
import datetime
import hashlib
import os
import secrets
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

import email_analysis
import url_analysis

NAME = "outlook"
LABEL = "Outlook"
REQUIRES_LOCALHOST = True   # Microsoft allows plain-http redirect URIs only for "localhost"
SCOPES = ["offline_access", "User.Read", "Mail.Read"]
GRAPH = "https://graph.microsoft.com/v1.0"
HTTP_TIMEOUT = (10, 60)

_pending = {}                 # OAuth state -> (PKCE verifier, created) for sign-ins in progress
_pending_lock = threading.Lock()
_PENDING_TTL = 900


def _tenant():
    return os.getenv("MS_TENANT") or "common"


def _authority():
    return f"https://login.microsoftonline.com/{_tenant()}/oauth2/v2.0"


def is_configured():
    return bool(os.getenv("MS_CLIENT_ID"))


def authorization_url(redirect_uri):
    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    with _pending_lock:
        now = time.time()
        for old in [s for s, (_, t) in _pending.items() if now - t > _PENDING_TTL]:
            _pending.pop(old, None)
        _pending[state] = (verifier, now)
    query = {
        "client_id": os.getenv("MS_CLIENT_ID"), "response_type": "code", "redirect_uri": redirect_uri,
        "response_mode": "query", "scope": " ".join(SCOPES), "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account",
    }
    return f"{_authority()}/authorize?{urlencode(query)}", state


def _token_request(data):
    data = dict(data, client_id=os.getenv("MS_CLIENT_ID"), scope=" ".join(SCOPES))
    if os.getenv("MS_CLIENT_SECRET"):
        data["client_secret"] = os.getenv("MS_CLIENT_SECRET")
    response = requests.post(f"{_authority()}/token", data=data, timeout=HTTP_TIMEOUT)
    body = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
    if response.status_code != 200 or "access_token" not in body:
        raise RuntimeError(f"Microsoft sign-in failed: {body.get('error_description') or body.get('error') or response.status_code}")
    return {
        "access_token": body["access_token"],
        "refresh_token": body.get("refresh_token") or data.get("refresh_token"),
        "expires_at": int(time.time()) + int(body.get("expires_in", 3600)),
        "scopes": body.get("scope", " ".join(SCOPES)),
    }


def exchange_code(authorization_response, state, redirect_uri):
    params = parse_qs(urlsplit(authorization_response).query)
    if "error" in params:
        raise RuntimeError(params.get("error_description", params["error"])[0])
    with _pending_lock:
        verifier, _ = _pending.pop(state, (None, 0))
    if not verifier:
        raise RuntimeError("Sign-in expired - please try again.")
    return _token_request({"grant_type": "authorization_code", "code": params["code"][0],
                           "redirect_uri": redirect_uri, "code_verifier": verifier})


def _fresh(credentials):
    if credentials.get("expires_at", 0) - 120 > time.time():
        return credentials
    if not credentials.get("refresh_token"):
        raise RuntimeError("Outlook session expired - please connect Outlook again.")
    return _token_request({"grant_type": "refresh_token", "refresh_token": credentials["refresh_token"]})


def _get(credentials, path, params=None):
    response = requests.get(f"{GRAPH}{path}", params=params, timeout=HTTP_TIMEOUT,
                            headers={"Authorization": f"Bearer {credentials['access_token']}"})
    if response.status_code == 401:
        raise RuntimeError("Outlook rejected the access token - please connect Outlook again.")
    response.raise_for_status()
    return response.json()


def account_address(credentials):
    me = _get(_fresh(credentials), "/me", {"$select": "mail,userPrincipalName"})
    return me.get("mail") or me.get("userPrincipalName") or ""


def normalise_message(msg):
    """Microsoft Graph message -> provider-neutral dict used by the analysis code."""
    headers = {}
    for h in msg.get("internetMessageHeaders") or []:
        headers.setdefault(h.get("name", ""), h.get("value", ""))
    sender = (msg.get("from") or {}).get("emailAddress") or {}
    from_field = f"{sender.get('name', '')} <{sender.get('address', '')}>".strip() if sender.get("address") else "Unknown"
    headers.setdefault("From", from_field)
    lower = {k.lower(): v for k, v in headers.items()}

    def trunc(value, limit=120):
        return value[:limit] + "..." if isinstance(value, str) and len(value) > limit else value

    body = msg.get("body") or {}
    content = body.get("content") or ""
    is_html = (body.get("contentType") or "").lower() == "html"
    text = email_analysis.html_to_text(content) if is_html else content
    received = msg.get("receivedDateTime")
    try:
        date_str = (datetime.datetime.fromisoformat(received.replace("Z", "+00:00")).astimezone()
                    .strftime("%Y-%m-%d %H:%M:%S")) if received else "Unknown"
    except ValueError:
        date_str = received
    _, from_addr = email_analysis.sender_address(from_field)
    return {
        "id": msg.get("id", "Unknown"),
        "provider": NAME,
        "snippet": trunc(msg.get("bodyPreview") or "No Snippet"),
        "date": date_str,
        "from": trunc(from_field),
        "subject": trunc(msg.get("subject") or "No Subject"),
        "return_path": trunc(lower.get("return-path", "Unknown")),
        "domain": email_analysis.domain_of(from_addr) or "Unknown",
        "spf": trunc(lower.get("received-spf", "Unknown")),
        "dkim": trunc(lower.get("authentication-results", "Unknown")),
        "received": trunc(lower.get("received", "Unknown")),
        "_headers": headers,
        "_body": " ".join(text.split())[:email_analysis.MAX_BODY_CHARS],
        "_links": url_analysis.extract_links(content),
        "is_phishing": False,
    }


def fetch_recent(credentials, limit=20):
    creds = _fresh(credentials)
    data = _get(creds, "/me/mailFolders/inbox/messages", {
        "$top": str(limit), "$orderby": "receivedDateTime desc",
        "$select": "id,subject,from,receivedDateTime,bodyPreview,body,internetMessageHeaders",
    })
    messages = []
    for item in data.get("value", []):
        try:
            messages.append(normalise_message(item))
        except Exception as e:  # one bad message must not stop the rest
            print(f"Outlook: could not read message {item.get('id')}: {e}")
    return messages, creds
