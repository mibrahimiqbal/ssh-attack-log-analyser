"""Match attacker behaviour to MITRE ATT&CK, a public catalogue of techniques.

Names and numbers were checked against https://attack.mitre.org in December 2026.
Matching is by simple text patterns, so treat a match as a clue, not proof.
"""
import re

PASSWORD_GUESSING = ("T1110.001", "Brute Force: Password Guessing")
PASSWORD_SPRAYING = ("T1110.003", "Brute Force: Password Spraying")
PROXY = ("T1090", "Proxy")

# \b means "edge of a word", so \bid\b matches "id" but not "video".
COMMAND_RULES = [
    ("T1082", "System Information Discovery", r"\buname\b|/proc/cpuinfo|/proc/meminfo|\blscpu\b"),
    ("T1033", "System Owner/User Discovery", r"\bwhoami\b|(^|[;&|]\s*)(id|w|who)\b"),
    ("T1057", "Process Discovery", r"(^|[;&|]\s*)(ps|top)\b"),
    ("T1083", "File and Directory Discovery", r"(^|[;&|]\s*)(ls|find)\b"),
    ("T1016", "System Network Configuration Discovery", r"\bifconfig\b|\bip\s+(a|addr|r|route)\b"),
    ("T1105", "Ingress Tool Transfer", r"\b(wget|curl|tftp|scp)\b"),
    ("T1222.002", "File and Directory Permissions Modification: Linux and Mac Permissions", r"\bch(mod|own|attr)\b"),
    ("T1053.003", "Scheduled Task/Job: Cron", r"\bcrontab\b|/etc/cron"),
    ("T1098.004", "Account Manipulation: SSH Authorized Keys", r"authorized_keys"),
    ("T1136.001", "Create Account: Local Account", r"\b(useradd|adduser)\b"),
    ("T1070.003", "Indicator Removal: Clear Command History", r"\bhistory\s+-c\b|\.bash_history"),
    ("T1690", "Prevent Command History Logging", r"\bunset\b.*\bHISTFILE\b|\bHISTFILE=/dev/null|\bHIST(FILE)?SIZE=0\b"),
    ("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", r"/etc/shadow\b"),
    ("T1049", "System Network Connections Discovery", r"\bnetstat\b|(^|[;&|]\s*)ss\s"),
    ("T1070.004", "Indicator Removal: File Deletion", r"(^|[;&|]\s*)rm\s"),
    ("T1496.001", "Resource Hijacking: Compute Hijacking", r"xmrig|minerd|stratum\+tcp"),
]
_COMPILED = [(number, name, re.compile(pattern, re.IGNORECASE))
             for number, name, pattern in COMMAND_RULES]


def techniques_for(command):
    """Return every (number, name) whose pattern appears in the command."""
    return [(number, name) for number, name, pattern in _COMPILED
            if pattern.search(command)]


def link(number):
    return "https://attack.mitre.org/techniques/" + number.replace(".", "/") + "/"
