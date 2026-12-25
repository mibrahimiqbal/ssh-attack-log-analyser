"""Convert the CyberLab honeynet dataset into Cowrie's own log format.

The dataset is real: https://doi.org/10.5281/zenodo.3687527 (CC BY 4.0).
Each day is one compressed JSON file that groups events by session, and IP
addresses are replaced with long codes. This file undoes those differences,
so the rest of the analyser doesn't need to know about them.
"""
import gzip
import json
import re
from datetime import date, timedelta

RELAY = re.compile(r"request to (\S+):(\d+) from ")
COMMAND = re.compile(r"Command (?:found|not found): (.*)", re.DOTALL)


def convert(event, day):
    """Turn one CyberLab event into a Cowrie event, or None if we don't need it."""
    # 12 characters are enough to tell the attackers apart and easy to read.
    source = event["src_ip_identifier"][:12]
    kind = event["eventid"]
    message = event.get("message") or ""
    result = {
        "eventid": kind,
        # A few session IDs were reused by other attackers or on other days.
        "session": f"{event['session_id']}-{day}-{source}",
        "src_ip": source,
        "timestamp": event["timestamp"],
    }
    if kind in ("cowrie.login.failed", "cowrie.login.success"):
        result |= {"username": event.get("username"), "password": event.get("password")}
    elif kind in ("cowrie.command.success", "cowrie.command.failed"):
        # This dataset has no event for the whole line, only for each command in it.
        found = COMMAND.match(message)
        if not found:
            return None
        result |= {"eventid": "cowrie.command.input", "input": found[1].strip()}
    elif kind == "cowrie.direct-tcpip.request":
        found = RELAY.search(message)
        if not found:
            return None
        result |= {"dst_ip": found[1][:12], "dst_port": int(found[2])}
    elif kind == "cowrie.session.file_download":
        result |= {"url": event.get("url"), "shasum": event.get("shasum")}
    elif kind == "cowrie.client.version":
        result["version"] = event.get("ssh_client_version")
    elif kind == "cowrie.session.closed":
        result["duration"] = event.get("duration")
    elif kind != "cowrie.session.connect":
        return None
    return result


def read_lines(path, on_bad_line=None):
    """Yield one Cowrie-style JSON line for each event in a daily file."""
    day = re.search(r"\d{4}-\d{2}-\d{2}", path.name)[0]
    # A visit can run past midnight, but some events are dated weeks away from
    # the day of the file they are in. We can't tell when those happened.
    allowed = (day, str(date.fromisoformat(day) + timedelta(days=1)))
    number = 0
    with gzip.open(path, "rt", encoding="utf-8") as file:
        sessions = json.load(file)
    for group in sessions:
        for events in group.values():
            for event in events:
                number += 1
                if event["timestamp"][:10] not in allowed:
                    if on_bad_line:
                        on_bad_line(number, f"dated {event['timestamp'][:10]}, in the file for {day}")
                    continue
                converted = convert(event, day)
                if converted:
                    yield json.dumps(converted)
