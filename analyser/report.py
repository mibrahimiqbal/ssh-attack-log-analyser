"""Write the findings as a Markdown report."""
from . import analysis, mitre
from .safe_text import markdown_code


def _table(headings, rows):
    lines = ["| " + " | ".join(headings) + " |", "|" + "---|" * len(headings)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines if rows else ["None found."]


def build_report(db, note=None):
    total = analysis.totals(db)
    if not total["sessions"]:
        return "# SSH attack report\n\nThere is no data yet.\n"
    after = analysis.after_login(db)
    lines = ["# SSH attack report", ""]
    if note:
        lines += [f"> **{note}**", ""]
    lines += [
        f"Covers {total['first_seen'][:10]} to {total['last_seen'][:10]} (UTC).", "",
        f"- {total['attempts']:,} login attempts from {total['ips']:,} IP addresses "
        f"over {total['sessions']:,} connections",
        f"- {total['successes']:,} logins that the decoy server accepted",
        f"- {total['commands']:,} commands recorded",
        f"- {total['relays']:,} requests to pass traffic on to other servers", "",
        "## What happened after a login was accepted", "",
        *_table(["What the attacker did", "Sessions"],
                [("Asked the server to pass on traffic", f"{after['relayed']:,}"),
                 ("Ran commands or downloaded files", f"{after['commands']:,}"),
                 ("Nothing recorded", f"{after['idle']:,}")]), "",
        "## Ports attackers wanted to reach", "",
        *_table(["Port", "Requests"],
                [(port, f"{count:,}") for port, count in analysis.relay_ports(db)]), "",
        "## Most-tried usernames", "",
        *_table(["Username", "Attempts"],
                [(markdown_code(v), f"{c:,}") for v, c in analysis.top_usernames(db)]), "",
        "## Most-tried passwords", "",
        *_table(["Password", "Attempts"],
                [(markdown_code(v), f"{c:,}") for v, c in analysis.top_passwords(db)]), "",
        "## Password guessing", "",
        f"IPs with at least {analysis.GUESS_LIMIT} failed logins within "
        f"{analysis.GUESS_WINDOW.seconds // 60} minutes, using {analysis.GUESS_PASSWORDS} or more passwords.", "",
        *_table(["IP address", "Most failures in the window"],
                [(markdown_code(ip), count) for ip, count in analysis.password_guessers(db)]), "",
        "## Password spraying", "",
        f"IPs that tried {analysis.SPRAY_USERS} or more usernames with "
        f"{analysis.SPRAY_PASSWORDS} or fewer passwords.", "",
        *_table(["IP address", "Usernames", "Passwords"],
                [(markdown_code(ip), u, p) for ip, u, p in analysis.password_sprayers(db)]), "",
        "## Shared SSH keys", "",
        f"SSH keys that {analysis.SHARED_KEY_IPS} or more IPs tried to plant. "
        "One key suggests one group behind all of them.", "",
        *_table(["Key fingerprint", "IP addresses"],
                [(markdown_code(key), count) for key, count in analysis.shared_ssh_keys(db)]), "",
        "## MITRE ATT&CK techniques", "",
        *_table(["Technique", "Name", "IP addresses"],
                [(f"[{number}]({mitre.link(number)})", name, count)
                 for number, name, count in analysis.techniques_seen(db)]), "",
        "Techniques are matched with simple text patterns, so check the commands "
        "before relying on a match.", "",
    ]
    return "\n".join(lines)
