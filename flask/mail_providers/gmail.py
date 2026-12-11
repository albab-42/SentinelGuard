"""Gmail provider (Google OAuth 2.0 + Gmail API, read-only scope)."""
import datetime
import html
import os

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build

import email_analysis

NAME = "gmail"
LABEL = "Gmail"
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def client_secrets_file():
    path = os.getenv("GOOGLE_CLIENT_SECRETS_FILE") or "client_secret.json"
    return path if os.path.isabs(path) else os.path.join(_BASE_DIR, path)


def is_configured():
    return os.path.exists(client_secrets_file())


def authorization_url(redirect_uri):
    flow = Flow.from_client_secrets_file(client_secrets_file(), scopes=SCOPES)
    flow.redirect_uri = redirect_uri
    # access_type=offline + prompt=consent -> Google returns a refresh token, so the mailbox
    # stays connected across restarts without logging in to Google every time.
    return flow.authorization_url(access_type="offline", include_granted_scopes="true", prompt="consent")


def exchange_code(authorization_response, state, redirect_uri):
    flow = Flow.from_client_secrets_file(client_secrets_file(), scopes=SCOPES, state=state)
    flow.redirect_uri = redirect_uri
    flow.fetch_token(authorization_response=authorization_response)
    return _to_dict(flow.credentials)


def _to_dict(creds):
    # client_id/secret are NOT stored: they are read from client_secret.json when needed.
    return {
        "token": creds.token,
        "refresh_token": creds.refresh_token,
        "token_uri": creds.token_uri,
        "scopes": list(creds.scopes or SCOPES),
        "expiry": creds.expiry.isoformat() if creds.expiry else None,
    }


def _from_dict(data):
    import json
    with open(client_secrets_file(), encoding="utf-8") as fh:
        client = json.load(fh).get("web") or {}
    expiry = datetime.datetime.fromisoformat(data["expiry"]) if data.get("expiry") else None
    return Credentials(
        token=data.get("token"), refresh_token=data.get("refresh_token"),
        token_uri=data.get("token_uri") or client.get("token_uri"),
        client_id=client.get("client_id"), client_secret=client.get("client_secret"),
        scopes=data.get("scopes") or SCOPES, expiry=expiry,
    )


def _service(credentials):
    creds = _from_dict(credentials)
    if not creds.valid and creds.refresh_token:
        creds.refresh(Request())
    return build("gmail", "v1", credentials=creds, cache_discovery=False), creds


def account_address(credentials):
    service, _ = _service(credentials)
    return service.users().getProfile(userId="me").execute().get("emailAddress", "")


def normalise_message(msg):
    """Gmail API message (format='full') -> provider-neutral dict used by the analysis code."""
    payload = msg.get("payload", {}) or {}
    raw_headers = {}
    for header in payload.get("headers", []) or []:
        raw_headers.setdefault(header.get("name", ""), header.get("value", ""))
    lower = {k.lower(): v for k, v in raw_headers.items()}

    def get(name):
        return lower.get(name.lower(), "Unknown")

    def trunc(value, limit=120):  # display only
        return value[:limit] + "..." if isinstance(value, str) and len(value) > limit else value

    from_field = get("From")
    _, from_addr = email_analysis.sender_address(from_field)
    internal = msg.get("internalDate")
    date_str = (datetime.datetime.fromtimestamp(int(internal) / 1000).strftime("%Y-%m-%d %H:%M:%S")
                if internal else "Unknown")
    auth = get("Authentication-Results") if "authentication-results" in lower else get("ARC-Authentication-Results")
    return {
        "id": msg.get("id", "Unknown"),
        "provider": NAME,
        "snippet": trunc(html.unescape(msg.get("snippet", "") or "No Snippet")),
        "date": date_str,
        "from": trunc(from_field),
        "subject": trunc(get("Subject")),
        "return_path": trunc(get("Return-Path")),
        "domain": email_analysis.domain_of(from_addr) or "Unknown",
        "spf": trunc(get("Received-SPF")),
        "dkim": trunc(auth),
        "received": trunc(get("Received")),
        "_headers": raw_headers,
        "_body": email_analysis.extract_gmail_body(payload),
        "_links": email_analysis.extract_gmail_links(payload),
        "is_phishing": False,
    }


def fetch_recent(credentials, limit=20):
    service, creds = _service(credentials)
    listing = service.users().messages().list(userId="me", maxResults=limit, labelIds=["INBOX"]).execute()
    messages = []
    for item in listing.get("messages", []):
        try:
            full = service.users().messages().get(userId="me", id=item["id"], format="full").execute()
            messages.append(normalise_message(full))
        except Exception as e:  # one bad message must not stop the rest
            print(f"Gmail: could not read message {item.get('id')}: {e}")
    return messages, _to_dict(creds)
