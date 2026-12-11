"""Mailbox providers for SentinelGuard.

Each provider module exposes the same small interface so the app treats them alike:

    NAME                                   short id stored with each email ('gmail', 'outlook')
    LABEL                                  human-readable name
    is_configured() -> bool                app credentials file / settings present?
    authorization_url(redirect_uri) -> (url, state)
    exchange_code(authorization_response, state, redirect_uri) -> credentials dict
    account_address(credentials) -> str   mailbox address, shown in the dashboard
    fetch_recent(credentials, limit) -> (messages, credentials)
        messages: list of normalised dicts with keys
            id, provider, date, from, subject, snippet, return_path, domain, spf, dkim, received,
            _headers (dict, not stored), _body (plain text, not stored), _links (list, not stored)
        credentials: possibly refreshed credentials - the caller saves them back.
"""
from . import gmail, outlook

PROVIDERS = {gmail.NAME: gmail, outlook.NAME: outlook}


def get(name):
    if name not in PROVIDERS:
        raise KeyError(f"Unknown mail provider: {name}")
    return PROVIDERS[name]
