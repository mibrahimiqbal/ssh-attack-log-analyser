# SSH attack log analyser

Finds out what attackers do when they reach an SSH server. It reads logs from
[Cowrie](https://github.com/cowrie/cowrie), a decoy server (honeypot), stores
them in a database, and turns them into a dashboard and a report.

**What it found:** in two weeks of real logs, 171 IP addresses planted the same
SSH key. That points to one coordinated attack, and rules that count failed
logins per address flagged none of them. **[Read the findings](docs/FINDINGS.md)**

![The dashboard, showing 100,547 login attempts from May 2019](docs/dashboard.png)

## What it does

- Ranks the usernames, passwords and IP addresses seen most often
- Finds **password guessing** (many failures in a short time) and **password
  spraying** (a few passwords tried on many accounts)
- Spots **coordinated attacks**, where many addresses plant the same SSH key
- Shows attackers using the server to **pass on traffic**, such as email
- Matches attackers' commands to [MITRE ATT&CK](https://attack.mitre.org) techniques
- Shows each accepted login step by step

## Try it

You need Python 3.11 or later. On Windows, in PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m analyser --sample import
.venv\Scripts\python -m analyser --sample web
```

Then open <http://localhost:5000>. Press Ctrl+C to stop. On Linux or macOS, use
`.venv/bin/python` instead.

The sample is made up. To use the real logs from the findings, download them
(about 26 MB) and import them:

```powershell
.venv\Scripts\python tools\download_cyberlab.py
.venv\Scripts\python -m analyser --cyberlab import
.venv\Scripts\python -m analyser --cyberlab web
```

With logs from your own Cowrie server:

```powershell
.venv\Scripts\python -m analyser import data\cowrie.json
.venv\Scripts\python -m analyser report data\report.md
.venv\Scripts\python -m analyser web
```

## How it works

```
Cowrie log -> parser.py -> database.py -> analysis.py -> web.py (dashboard)
 (JSON)       checks each    SQLite        SQL queries    report.py (Markdown)
              line                         and mitre.py
```

`cyberlab.py` first converts the real dataset into Cowrie's own format.

## Keeping it safe

Everything in the log was typed by an attacker, so nothing in it is trusted.

| Risk | Protection |
|---|---|
| SQL injection | Values go in through `?` placeholders. Column names come from a fixed list. |
| Script in a username (XSS) | The page template escapes all text, and the browser is told to run no scripts. |
| Clicking a malware link | Links are shown as `hxxp://`, so they can't be opened. |
| Someone else opening the dashboard | It accepts connections only from this computer. |
| Publishing real data | Git ignores the `data` folder. |

## Limits

- Techniques are matched with text patterns. They miss disguised commands and
  can match harmless ones.
- The detection limits are my own choices, tested on one server's logs from 2019.
  The [findings](docs/FINDINGS.md#testing-my-own-rules) show where they fail.
- A coordinated attack is found only if it plants the same SSH key.
- The dashboard has no login, so it isn't suitable for a public website.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

## Credits

The real logs are from the [CyberLab honeynet dataset](https://doi.org/10.5281/zenodo.3687527)
by Sedlar, Kren, Štefanič Južnič and Volk, licensed
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). They aren't copied
into this repository.

