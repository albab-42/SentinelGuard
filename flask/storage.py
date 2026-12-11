"""Local SQLite storage for SentinelGuard (replaces the former MongoDB Atlas database).

Everything is kept in a single file on this machine (default: flask/instance/sentinelguard.sqlite3).
Each "collection" from the old Mongo design is a table holding a JSON document plus a few
indexed columns used for lookups and ordering. Only the Python standard library is used.
"""
import datetime
import json
import os
import sqlite3
import threading

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get(
    "SENTINELGUARD_DB",
    os.path.join(_BASE_DIR, "instance", "sentinelguard.sqlite3"),
)

_init_lock = threading.Lock()
_initialised = False

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
-- Gmail messages analysed by the email model (was Mongo 'email_logs')
CREATE TABLE IF NOT EXISTS email_logs (
    email_id   TEXT PRIMARY KEY,
    date       TEXT,
    data       TEXT NOT NULL
);
-- Per-email header/metadata log shown on the "Deep Layer Analysis" page (was 'metadata')
CREATE TABLE IF NOT EXISTS metadata_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    data       TEXT NOT NULL
);
-- Known-phishing header records used for metadata matching (was 'meta_collection')
CREATE TABLE IF NOT EXISTS phishing_metadata (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    data       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    data       TEXT NOT NULL
);
-- Browsing traffic captured by the extension (was 'traffic_data')
CREATE TABLE IF NOT EXISTS traffic (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    data       TEXT NOT NULL
);
-- Connected mailbox accounts (one per provider: 'gmail', later 'outlook').
-- OAuth tokens live here on this machine, never in the browser cookie.
CREATE TABLE IF NOT EXISTS mail_accounts (
    provider     TEXT PRIMARY KEY,
    account      TEXT,
    credentials  TEXT NOT NULL,
    connected_at TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
-- Small key/value settings (e.g. SHA-256 hash of the extension pairing token)
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- On-device phishing verdicts reported by the browser extension (one row per page check)
CREATE TABLE IF NOT EXISTS page_verdicts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    url        TEXT NOT NULL,
    data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_page_verdicts_url ON page_verdicts(url);
-- VirusTotal file results cached by SHA-256 (was 'Results' + 'Details')
CREATE TABLE IF NOT EXISTS file_scans (
    sha256      TEXT PRIMARY KEY,
    analysis_id TEXT,
    result      TEXT,
    details     TEXT NOT NULL,
    timestamp   TEXT NOT NULL
);
"""


def _now():
    return datetime.datetime.now().isoformat(sep=" ", timespec="seconds")


def _json_default(value):
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat(sep=" ", timespec="seconds") if isinstance(value, datetime.datetime) else value.isoformat()
    return str(value)


def _dumps(doc):
    return json.dumps(doc, default=_json_default)


def _connect():
    global _initialised
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    if not _initialised:
        with _init_lock:
            if not _initialised:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(_SCHEMA)
                _migrate(conn)
                conn.commit()
                _initialised = True
    return conn


def _migrate(conn):
    """Small in-place upgrades for databases created by earlier versions."""
    email_cols = {row[1] for row in conn.execute("PRAGMA table_info(email_logs)")}
    if "provider" not in email_cols:
        conn.execute("ALTER TABLE email_logs ADD COLUMN provider TEXT DEFAULT 'gmail'")


def _query_docs(sql, params=()):
    with _connect() as conn:
        return [json.loads(row["data"]) for row in conn.execute(sql, params)]


# ---------------------------------------------------------------- users
def get_user(username):
    with _connect() as conn:
        row = conn.execute("SELECT username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def user_count():
    with _connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username, password_hash):
    """Returns False if the username is already taken."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, password_hash, _now()),
            )
        return True
    except sqlite3.IntegrityError:
        return False


# ---------------------------------------------------------------- email logs
def clear_emails(provider=None):
    """Delete stored emails - all of them, or only those from one provider."""
    with _connect() as conn:
        if provider:
            conn.execute("DELETE FROM email_logs WHERE provider = ?", (provider,))
        else:
            conn.execute("DELETE FROM email_logs")


def upsert_email(email_doc):
    provider = email_doc.get("provider") or "gmail"
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO email_logs (email_id, date, data, provider) VALUES (?, ?, ?, ?)",
            (f"{provider}:{email_doc.get('id')}", email_doc.get("date"), _dumps(email_doc), provider),
        )


def list_emails():
    return _query_docs("SELECT data FROM email_logs ORDER BY date DESC")


def latest_email():
    docs = _query_docs("SELECT data FROM email_logs ORDER BY date DESC LIMIT 1")
    return docs[0] if docs else None


# ---------------------------------------------------------------- connected mail accounts
def save_mail_account(provider, account, credentials):
    now = _now()
    with _connect() as conn:
        existing = conn.execute("SELECT connected_at FROM mail_accounts WHERE provider = ?", (provider,)).fetchone()
        conn.execute(
            "INSERT OR REPLACE INTO mail_accounts (provider, account, credentials, connected_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (provider, account, _dumps(credentials), existing["connected_at"] if existing else now, now),
        )


def get_mail_account(provider):
    with _connect() as conn:
        row = conn.execute("SELECT * FROM mail_accounts WHERE provider = ?", (provider,)).fetchone()
    if not row:
        return None
    return {"provider": row["provider"], "account": row["account"],
            "credentials": json.loads(row["credentials"]),
            "connected_at": row["connected_at"], "updated_at": row["updated_at"]}


def list_mail_accounts():
    """Connected accounts WITHOUT their credentials (safe to show in the UI)."""
    with _connect() as conn:
        rows = conn.execute("SELECT provider, account, connected_at, updated_at FROM mail_accounts").fetchall()
    return [dict(r) for r in rows]


def delete_mail_account(provider):
    with _connect() as conn:
        conn.execute("DELETE FROM mail_accounts WHERE provider = ?", (provider,))


# ---------------------------------------------------------------- generic append-only logs
def _append(table, doc):
    with _connect() as conn:
        conn.execute(f"INSERT INTO {table} (timestamp, data) VALUES (?, ?)", (_now(), _dumps(doc)))


def _recent(table, limit=None):
    sql = f"SELECT data FROM {table} ORDER BY id DESC"
    if limit:
        sql += " LIMIT ?"
        return _query_docs(sql, (int(limit),))
    return _query_docs(sql)


def add_metadata_log(doc):
    _append("metadata_logs", doc)


def recent_metadata_logs(limit=15):
    return _recent("metadata_logs", limit)


def add_phishing_metadata(doc):
    _append("phishing_metadata", doc)


def recent_phishing_metadata(limit=100):
    return _recent("phishing_metadata", limit)


def add_alert(doc):
    _append("alerts", doc)


def recent_alerts(limit=50):
    return _recent("alerts", limit)


def add_traffic(doc):
    _append("traffic", doc)


def list_traffic(limit=None):
    return _recent("traffic", limit)


def add_traffic_many(docs):
    now = _now()
    with _connect() as conn:
        conn.executemany("INSERT INTO traffic (timestamp, data) VALUES (?, ?)", [(now, _dumps(d)) for d in docs])


def traffic_count():
    with _connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]


# ---------------------------------------------------------------- extension page verdicts
def add_page_verdict(doc):
    with _connect() as conn:
        conn.execute("INSERT INTO page_verdicts (timestamp, url, data) VALUES (?, ?, ?)",
                     (_now(), doc["url"], _dumps(doc)))


def recent_page_verdicts(limit=200):
    return _query_docs("SELECT data FROM page_verdicts ORDER BY id DESC LIMIT ?", (int(limit),))


def verdicts_for_urls(urls):
    """Latest extension verdict for each of the given page URLs -> {url: doc}."""
    urls = list(set(urls))
    found = {}
    with _connect() as conn:
        for i in range(0, len(urls), 500):
            chunk = urls[i:i + 500]
            marks = ",".join("?" * len(chunk))
            rows = conn.execute(f"SELECT url, data FROM page_verdicts WHERE url IN ({marks}) ORDER BY id", chunk)
            for row in rows:
                found[row["url"]] = json.loads(row["data"])  # later rows overwrite -> newest wins
    return found


# ---------------------------------------------------------------- settings
def get_setting(key, default=None):
    with _connect() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key, value):
    with _connect() as conn:
        conn.execute("INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                     (key, value, _now()))


def delete_setting(key):
    with _connect() as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))


# ---------------------------------------------------------------- file scans
def get_file_scan(sha256):
    with _connect() as conn:
        row = conn.execute(
            "SELECT sha256, analysis_id, result, details FROM file_scans WHERE sha256 = ?", (sha256,)
        ).fetchone()
    if not row:
        return None
    return {
        "sha256": row["sha256"],
        "analysis_id": row["analysis_id"],
        "result": row["result"],
        "details": json.loads(row["details"]),
    }


def save_file_scan(sha256, analysis_id, result, details):
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO file_scans (sha256, analysis_id, result, details, timestamp) VALUES (?, ?, ?, ?, ?)",
            (sha256, analysis_id, result, _dumps(details), _now()),
        )
