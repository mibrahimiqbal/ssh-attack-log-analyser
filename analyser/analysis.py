"""Ask questions of the database. Each function answers one question."""
import base64
import hashlib
import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta

from . import mitre

GUESS_LIMIT = 20                       # This many failed logins...
GUESS_WINDOW = timedelta(minutes=5)    # ...in this long counts as guessing,
GUESS_PASSWORDS = 5                    # if at least this many passwords were tried.
SHARED_KEY_IPS = 3                     # One SSH key planted from this many IPs is a campaign.
SPRAY_USERS = 10                       # This many usernames...
SPRAY_PASSWORDS = 3                    # ...with no more passwords than this is spraying.


SSH_KEY = re.compile(r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+) (AAAA[A-Za-z0-9+/=]+)")


def totals(db):
    row = db.execute("""
        SELECT (SELECT COUNT(*) FROM sessions)                        AS sessions,
               (SELECT COUNT(DISTINCT src_ip) FROM sessions)          AS ips,
               (SELECT COUNT(*) FROM login_attempts)                  AS attempts,
               (SELECT COUNT(*) FROM login_attempts WHERE success = 1) AS successes,
               (SELECT COUNT(*) FROM commands)                        AS commands,
               (SELECT COUNT(*) FROM relays)                          AS relays,
               (SELECT MIN(started_at) FROM sessions)                 AS first_seen,
               (SELECT MAX(started_at) FROM sessions)                 AS last_seen
    """).fetchone()
    return dict(row)


def _top(db, column, limit):
    # A column name can't be a ? placeholder, so it is checked against a
    # fixed list (an "allowlist") before it goes into the SQL.
    if column not in ("username", "password"):
        raise ValueError("column not allowed")
    rows = db.execute(
        f"""SELECT {column} AS value, COUNT(*) AS count FROM login_attempts
            WHERE {column} IS NOT NULL GROUP BY {column} ORDER BY count DESC, value LIMIT ?""", (limit,))
    return [(row["value"], row["count"]) for row in rows]


def top_usernames(db, limit=10):
    return _top(db, "username", limit)


def top_passwords(db, limit=10):
    return _top(db, "password", limit)


def top_ips(db, limit=10):
    rows = db.execute("""
        SELECT s.src_ip AS value, COUNT(*) AS count
        FROM login_attempts AS l JOIN sessions AS s ON s.id = l.session_id
        GROUP BY s.src_ip ORDER BY count DESC, value LIMIT ?""", (limit,))
    return [(row["value"], row["count"]) for row in rows]


def attempts_per_day(db):
    """Return (day, count) for every day in the range, including quiet days."""
    counts = {row["day"]: row["count"] for row in db.execute(
        """SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS count
           FROM login_attempts GROUP BY day""")}
    if not counts:
        return []
    day, last = date.fromisoformat(min(counts)), date.fromisoformat(max(counts))
    result = []
    while day <= last:
        result.append((day.isoformat(), counts.get(day.isoformat(), 0)))
        day += timedelta(days=1)
    return result


def most_in_window(times, window):
    """Return the most events that fall inside any stretch of this length.

    This is the "sliding window" method. `start` only ever moves forward, so
    each time is visited at most twice: O(n) after sorting.
    """
    times = sorted(times)
    best = start = 0
    for end, moment in enumerate(times):
        while moment - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def password_guessers(db):
    """Find IPs that failed many logins, with several passwords, in a short time."""
    times = defaultdict(list)
    passwords = defaultdict(set)
    for row in db.execute("""
            SELECT s.src_ip, l.timestamp, l.password FROM login_attempts AS l
            JOIN sessions AS s ON s.id = l.session_id
            WHERE l.success = 0 AND l.password IS NOT NULL"""):
        times[row["src_ip"]].append(datetime.fromisoformat(row["timestamp"]))
        passwords[row["src_ip"]].add(row["password"])
    # Real logs hold IPs that repeat one password many times. That isn't guessing.
    found = [(ip, most_in_window(stamps, GUESS_WINDOW)) for ip, stamps in times.items()
             if len(passwords[ip]) >= GUESS_PASSWORDS]
    return sorted([item for item in found if item[1] >= GUESS_LIMIT],
                  key=lambda item: -item[1])


def password_sprayers(db):
    """Find IPs that tried very few passwords against many usernames."""
    rows = db.execute("""
        SELECT s.src_ip, COUNT(DISTINCT l.username) AS users,
               COUNT(DISTINCT l.password) AS passwords
        FROM login_attempts AS l JOIN sessions AS s ON s.id = l.session_id
        WHERE l.password IS NOT NULL
        GROUP BY s.src_ip
        HAVING users >= ? AND passwords <= ?
        ORDER BY users DESC""", (SPRAY_USERS, SPRAY_PASSWORDS))
    return [(row["src_ip"], row["users"], row["passwords"]) for row in rows]


def key_fingerprint(encoded):
    """Return a key's SHA-256 fingerprint, written the way ssh-keygen writes it."""
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:  # Cut short or damaged, so use the text itself.
        raw = encoded.encode()
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def shared_ssh_keys(db):
    """Find SSH keys that several IPs tried to plant.

    An attacker can change IP address for every login, but planting the same
    key shows that the same people are behind them.
    """
    ips = defaultdict(set)
    for row in db.execute("""SELECT s.src_ip, c.input FROM commands AS c
                             JOIN sessions AS s ON s.id = c.session_id
                             WHERE c.input LIKE '%AAAA%'"""):
        for encoded in SSH_KEY.findall(row["input"]):
            ips[key_fingerprint(encoded)].add(row["src_ip"])
    found = [(key, len(sources)) for key, sources in ips.items() if len(sources) >= SHARED_KEY_IPS]
    return sorted(found, key=lambda item: (-item[1], item[0]))


def techniques_seen(db):
    """Count how many IPs used each MITRE ATT&CK technique."""
    ips = defaultdict(set)
    for ip, _ in password_guessers(db):
        ips[mitre.PASSWORD_GUESSING].add(ip)
    for ip, _, _ in password_sprayers(db):
        ips[mitre.PASSWORD_SPRAYING].add(ip)
    for row in db.execute("""
            SELECT s.src_ip, c.input FROM commands AS c
            JOIN sessions AS s ON s.id = c.session_id"""):
        for technique in mitre.techniques_for(row["input"]):
            ips[technique].add(row["src_ip"])
    for row in db.execute("""SELECT DISTINCT s.src_ip FROM relays AS r
                             JOIN sessions AS s ON s.id = r.session_id"""):
        ips[mitre.PROXY].add(row["src_ip"])
    counts = Counter({technique: len(found) for technique, found in ips.items()})
    return [(number, name, count) for (number, name), count
            in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def after_login(db):
    """Count what attackers did in each session where a login was accepted."""
    row = db.execute("""
        SELECT COUNT(*) AS total,
               COALESCE(SUM(relayed), 0) AS relayed,
               COALESCE(SUM(NOT relayed AND ran), 0) AS commands,
               COALESCE(SUM(NOT relayed AND NOT ran), 0) AS idle
        FROM (SELECT EXISTS (SELECT 1 FROM relays WHERE session_id = s.id) AS relayed,
                     EXISTS (SELECT 1 FROM commands WHERE session_id = s.id)
                     OR EXISTS (SELECT 1 FROM downloads WHERE session_id = s.id) AS ran
              FROM sessions AS s
              WHERE EXISTS (SELECT 1 FROM login_attempts AS l
                            WHERE l.session_id = s.id AND l.success = 1))""").fetchone()
    return dict(row)


def relay_ports(db, limit=8):
    """Rank the ports that attackers asked the server to connect to."""
    rows = db.execute("""SELECT port AS value, COUNT(*) AS count FROM relays
                         WHERE port IS NOT NULL
                         GROUP BY port ORDER BY count DESC, value LIMIT ?""", (limit,))
    return [(row["value"], row["count"]) for row in rows]


def break_ins(db, limit=50):
    """List sessions where a login worked, starting with the most active."""
    return db.execute("""
        SELECT s.id, s.src_ip, s.started_at, s.duration,
               (SELECT COUNT(*) FROM commands AS c WHERE c.session_id = s.id) AS commands,
               (SELECT COUNT(*) FROM downloads AS d WHERE d.session_id = s.id) AS downloads,
               (SELECT COUNT(*) FROM relays AS r WHERE r.session_id = s.id) AS relays
        FROM sessions AS s
        WHERE EXISTS (SELECT 1 FROM login_attempts AS l
                      WHERE l.session_id = s.id AND l.success = 1)
        ORDER BY commands + downloads DESC, relays DESC, s.started_at DESC LIMIT ?""", (limit,)).fetchall()


def session_details(db, session_id):
    """Return everything known about one session, or None if it doesn't exist."""
    session = db.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
    if session is None:
        return None
    logins = db.execute("""SELECT timestamp, username, password, success FROM login_attempts
                           WHERE session_id = ? ORDER BY timestamp""", (session_id,)).fetchall()
    commands = [(row["timestamp"], row["input"], mitre.techniques_for(row["input"]))
                for row in db.execute("""SELECT timestamp, input FROM commands
                    WHERE session_id = ? ORDER BY timestamp""", (session_id,))]
    downloads = db.execute("""SELECT timestamp, url, sha256 FROM downloads
                              WHERE session_id = ? ORDER BY timestamp""", (session_id,)).fetchall()
    relays = db.execute("""SELECT target, port, COUNT(*) AS count FROM relays WHERE session_id = ?
                           GROUP BY target, port ORDER BY count DESC LIMIT 50""", (session_id,)).fetchall()
    return {"session": session, "relays": relays, "logins": logins, "commands": commands, "downloads": downloads}
