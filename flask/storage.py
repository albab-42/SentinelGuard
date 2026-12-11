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
                conn.commit()
                _initialised = True
    return conn


def _query_docs(sql, params=()):
    with _connect() as conn:
        return [json.loads(row["data"]) for row in conn.execute(sql, params)]


# ---------------------------------------------------------------- users
def get_user(username):
    with _connect() as conn:
        row = conn.execute("SELECT username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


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
def clear_emails():
    with _connect() as conn:
        conn.execute("DELETE FROM email_logs")


def upsert_email(email_doc):
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO email_logs (email_id, date, data) VALUES (?, ?, ?)",
            (str(email_doc.get("id")), email_doc.get("date"), _dumps(email_doc)),
        )


def list_emails():
    return _query_docs("SELECT data FROM email_logs ORDER BY date DESC")


def latest_email():
    docs = _query_docs("SELECT data FROM email_logs ORDER BY date DESC LIMIT 1")
    return docs[0] if docs else None


def set_email_phishing(email_id, is_phishing):
    with _connect() as conn:
        row = conn.execute("SELECT data FROM email_logs WHERE email_id = ?", (str(email_id),)).fetchone()
        if row:
            doc = json.loads(row["data"])
            doc["is_phishing"] = bool(is_phishing)
            conn.execute("UPDATE email_logs SET data = ? WHERE email_id = ?", (_dumps(doc), str(email_id)))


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
