"""Store events in SQLite, a database kept in a single file."""
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id             TEXT PRIMARY KEY,
    src_ip         TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    duration       REAL,
    client_version TEXT
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id         INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    timestamp  TEXT NOT NULL,
    username   TEXT NOT NULL,
    password   TEXT,  -- NULL when the attacker used an SSH key instead
    success    INTEGER NOT NULL CHECK (success IN (0, 1)),
    line_hash  TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS commands (
    id         INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    timestamp  TEXT NOT NULL,
    input      TEXT NOT NULL,
    line_hash  TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS downloads (
    id         INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    timestamp  TEXT NOT NULL,
    url        TEXT NOT NULL,
    sha256     TEXT,
    line_hash  TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS relays (
    id         INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    timestamp  TEXT NOT NULL,
    target     TEXT NOT NULL,
    port       INTEGER,
    line_hash  TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(src_ip);
CREATE INDEX IF NOT EXISTS idx_logins_session ON login_attempts(session_id);
CREATE INDEX IF NOT EXISTS idx_logins_time ON login_attempts(timestamp);
CREATE INDEX IF NOT EXISTS idx_commands_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS idx_downloads_session ON downloads(session_id);
CREATE INDEX IF NOT EXISTS idx_relays_session ON relays(session_id);
"""


def connect(path):
    """Open the database, creating the file and tables if needed."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row  # Lets us write row["username"].
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    return db


def _text(value):
    return "" if value is None else str(value)


def _password(details):
    password = details.get("password")
    return None if password is None else str(password)


def _port(details):
    port = details.get("dst_port")
    return port if isinstance(port, int) and 0 <= port <= 65535 else None


def _seconds(details):
    """Read the session length. Newer Cowrie versions use milliseconds."""
    try:
        if "duration_ms" in details:
            return float(details["duration_ms"]) / 1000
        return float(details["duration"])
    except (KeyError, TypeError, ValueError):
        return None


def save_event(db, event):
    """Save one event. Return True if it added a new row.

    Every value goes in through a ? placeholder. SQLite then treats it as
    data only, so an attacker's text can never become part of the SQL.
    """
    details = event.details
    # Any event can be the first we see of a session, for example when a log
    # file starts halfway through one. Keep the earliest time we see.
    db.execute(
        """INSERT INTO sessions (id, src_ip, started_at) VALUES (?, ?, ?)
           ON CONFLICT(id) DO UPDATE
           SET started_at = MIN(started_at, excluded.started_at)""",
        (event.session, event.src_ip, event.timestamp),
    )
    common = (event.session, event.timestamp)

    if event.kind in ("cowrie.login.failed", "cowrie.login.success"):
        cursor = db.execute(
            """INSERT OR IGNORE INTO login_attempts
               (session_id, timestamp, username, password, success, line_hash)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (*common, _text(details.get("username")), _password(details),
             int(event.kind.endswith("success")), event.line_hash),
        )
    elif event.kind == "cowrie.command.input":
        cursor = db.execute(
            """INSERT OR IGNORE INTO commands (session_id, timestamp, input, line_hash)
               VALUES (?, ?, ?, ?)""",
            (*common, _text(details.get("input")), event.line_hash),
        )
    elif event.kind == "cowrie.session.file_download":
        cursor = db.execute(
            """INSERT OR IGNORE INTO downloads
               (session_id, timestamp, url, sha256, line_hash) VALUES (?, ?, ?, ?, ?)""",
            (*common, _text(details.get("url")), _text(details.get("shasum")), event.line_hash),
        )
    elif event.kind == "cowrie.direct-tcpip.request":
        cursor = db.execute(
            """INSERT OR IGNORE INTO relays
               (session_id, timestamp, target, port, line_hash) VALUES (?, ?, ?, ?, ?)""",
            (*common, _text(details.get("dst_ip")), _port(details), event.line_hash),
        )
    elif event.kind == "cowrie.client.version":
        db.execute("UPDATE sessions SET client_version = ? WHERE id = ?",
                   (_text(details.get("version")), event.session))
        return False
    elif event.kind == "cowrie.session.closed":
        db.execute("UPDATE sessions SET duration = ? WHERE id = ?",
                   (_seconds(details), event.session))
        return False
    else:
        return False
    return cursor.rowcount == 1


def save_events(db, events):
    """Save many events in one transaction: all are saved, or none are."""
    with db:
        return sum(save_event(db, event) for event in events)
