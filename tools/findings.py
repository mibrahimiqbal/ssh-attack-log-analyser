"""Print every number used in docs/FINDINGS.md, so anyone can check them.

Run:  python tools/findings.py   (after importing the CyberLab logs)
"""
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from analyser import analysis, database  # noqa: E402
from analyser.__main__ import CYBERLAB_DB  # noqa: E402

if not CYBERLAB_DB.is_file():
    raise SystemExit("Import the CyberLab logs first. The README shows how.")
db = database.connect(CYBERLAB_DB)
LOGINS = "login_attempts AS l JOIN sessions AS s ON s.id = l.session_id"
SWARM = "SSH-2.0-libssh2_1.8.2"


def rows(sql, *values):
    return [tuple(row) for row in db.execute(sql, values)]


def one(sql, *values):
    result = rows(sql, *values)[0]
    return result[0] if len(result) == 1 else result


def show(label, value):
    print(f"{label}: {value}")


def seconds_until(table):
    """Median seconds from an accepted login to the first row in this table."""
    pairs = rows(f"""SELECT MIN(l.timestamp),
                            (SELECT MIN(timestamp) FROM {table} WHERE session_id = l.session_id) AS first
                     FROM login_attempts AS l WHERE l.success = 1
                     GROUP BY l.session_id HAVING first IS NOT NULL""")
    gaps = [(datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() for a, b in pairs]
    return round(statistics.median(gaps), 1), len(gaps)


print("== Overview")
for name, value in analysis.totals(db).items():
    show(name, value)
show("IPs that tried to log in", one(f"SELECT COUNT(DISTINCT src_ip) FROM {LOGINS}"))
show("attempts without a password", one("SELECT COUNT(*) FROM login_attempts WHERE password IS NULL"))
show("after an accepted login", analysis.after_login(db))

print("\n== root/admin")
show("accepted root/admin logins, IPs", one(
    f"SELECT COUNT(*), COUNT(DISTINCT src_ip) FROM {LOGINS} WHERE username='root' AND password='admin' AND success=1"))
show("...of which by the Go client", one(
    f"""SELECT COUNT(*), COUNT(DISTINCT src_ip) FROM {LOGINS}
        WHERE username='root' AND password='admin' AND success=1 AND client_version='SSH-2.0-Go'"""))
per_ip = [count for _, count in analysis.top_ips(db, 10_000)]
show("IPs with 2,000+ attempts, their share",
     (sum(c >= 2000 for c in per_ip), round(sum(c for c in per_ip if c >= 2000) / sum(per_ip), 3)))

print("\n== Relays")
show("IPs, sessions, targets", one("""SELECT COUNT(DISTINCT src_ip), COUNT(DISTINCT session_id), COUNT(DISTINCT target)
                                      FROM relays JOIN sessions AS s ON s.id = session_id"""))
show("ports", analysis.relay_ports(db))
show("email share (25, 465, 587)", one("SELECT ROUND(AVG(port IN (25, 465, 587)), 3) FROM relays"))

print("\n== The shared key")
show("shared keys", analysis.shared_ssh_keys(db))
show("swarm IPs", one("SELECT COUNT(DISTINCT src_ip) FROM sessions WHERE client_version=?", SWARM))
show("swarm attempts, accepted, different logins", one(
    f"""SELECT COUNT(*), SUM(success), COUNT(DISTINCT username || '/' || password)
        FROM {LOGINS} WHERE client_version=?""", SWARM))
swarm = [count for _, count in rows(
    f"SELECT src_ip, COUNT(*) FROM {LOGINS} WHERE client_version=? GROUP BY src_ip", SWARM)]
show("attempts per swarm IP that tried: count, median, most", (len(swarm), statistics.median(swarm), max(swarm)))
planters = {ip for ip, in rows("""SELECT DISTINCT src_ip FROM commands JOIN sessions AS s ON s.id = session_id
                                  WHERE input LIKE '%ssh-rsa AAAAB3NzaC1yc2EAAAABJQ%'""")}
show("IPs planting this key", len(planters))
show("...using the swarm's client", len(planters & {ip for ip, in rows(
    "SELECT DISTINCT src_ip FROM sessions WHERE client_version=?", SWARM)}))
show("...flagged for guessing", len(planters & {ip for ip, _ in analysis.password_guessers(db)}))
show("...flagged for spraying", len(planters & {ip for ip, _, _ in analysis.password_sprayers(db)}))

print("\n== Speed")
show("median seconds to first command, sessions", seconds_until("commands"))
show("median seconds to first relay, sessions", seconds_until("relays"))

print("\n== Downloads")
show("downloads, different files", one("SELECT COUNT(*), COUNT(DISTINCT sha256) FROM downloads"))
show("IPs that ran commands", one("SELECT COUNT(DISTINCT src_ip) FROM commands JOIN sessions AS s ON s.id=session_id"))

print("\n== Testing the guessing rule: IPs flagged")
times, passwords = defaultdict(list), defaultdict(set)
for ip, stamp, password in rows(f"SELECT src_ip, l.timestamp, password FROM {LOGINS} WHERE success=0"):
    times[ip].append(datetime.fromisoformat(stamp))
    passwords[ip].add(password)
show("IPs with a failed login", len(times))
for minutes in (1, 5, 60):
    most = {ip: analysis.most_in_window(stamps, timedelta(minutes=minutes)) for ip, stamps in times.items()}
    for limit in (5, 10, 20, 22):
        flagged = [ip for ip in most if most[ip] >= limit]
        print(f"{limit:>3} failures in {minutes:>2} min: {len(flagged):>3}, "
              f"and with 5+ passwords: {sum(len(passwords[ip]) >= 5 for ip in flagged):>3}")
show("flagged by the final rule", analysis.password_guessers(db))
show("flagged for spraying", analysis.password_sprayers(db))
show("techniques", [(number, count) for number, _, count in analysis.techniques_seen(db)])
