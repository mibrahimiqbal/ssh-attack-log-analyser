"""Read a Cowrie log: a text file with one JSON object on each line."""
import hashlib
import json
from dataclasses import dataclass

# The log holds many kinds of event. We only store these.
WANTED_EVENTS = {
    "cowrie.session.connect",
    "cowrie.client.version",
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.command.input",
    "cowrie.session.file_download",
    "cowrie.direct-tcpip.request",  # Asks the server to pass traffic on.
    "cowrie.session.closed",
}
MAX_TEXT = 2000  # Attackers choose what they send, so limit how much we keep.


@dataclass
class Event:
    kind: str
    session: str
    src_ip: str
    timestamp: str
    details: dict
    line_hash: str  # A fingerprint of the line, used to skip repeats.


def clean(text):
    """Shorten text and replace characters that can't be saved as UTF-8."""
    return text[:MAX_TEXT].encode("utf-8", "replace").decode("utf-8")


def parse_line(line):
    """Turn one line into an Event. Return None for events we don't store.

    Raises ValueError if the line is damaged.
    """
    data = json.loads(line)  # JSONDecodeError is a kind of ValueError.
    if not isinstance(data, dict):
        raise ValueError("line is not a JSON object")
    if str(data.get("eventid")) not in WANTED_EVENTS:
        return None
    for field in ("session", "src_ip", "timestamp"):
        if not isinstance(data.get(field), str):
            raise ValueError(f"missing {field}")
    details = {key: clean(value) if isinstance(value, str) else value
               for key, value in data.items()}
    return Event(
        kind=data["eventid"],
        session=details["session"],
        src_ip=details["src_ip"],
        timestamp=details["timestamp"],
        details=details,
        line_hash=hashlib.sha256(line.strip().encode("utf-8")).hexdigest(),
    )


def read_events(path, on_bad_line=None):
    """Yield events one at a time, so a huge log never fills the memory."""
    with open(path, encoding="utf-8", errors="replace") as file:
        yield from parse_lines(file, on_bad_line)


def parse_lines(lines, on_bad_line=None):
    """Yield an event for each good line, and report each damaged one."""
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = parse_line(line)
        except ValueError as error:
            if on_bad_line:
                on_bad_line(number, error)
            continue
        if event:
            yield event
