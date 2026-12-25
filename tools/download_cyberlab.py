"""Download 14 days of real attack logs from the CyberLab honeynet dataset.

About 26 MB from Zenodo, saved in data/cyberlab. Each file is checked against
the checksum that Zenodo publishes.

Run:  python tools/download_cyberlab.py
"""
import hashlib
import json
import urllib.request
from pathlib import Path

RECORD = "https://zenodo.org/api/records/3687527"
DAYS = [f"cyberlab_2019-05-{day}.json.gz" for day in range(13, 27)]
OUTPUT = Path(__file__).parent.parent / "data" / "cyberlab"


def fetch(url):
    with urllib.request.urlopen(url, timeout=90) as response:
        return response.read()


OUTPUT.mkdir(parents=True, exist_ok=True)
files = {file["key"]: file for file in json.loads(fetch(RECORD))["files"]}
for name in DAYS:
    expected = files[name]["checksum"].removeprefix("md5:")
    target = OUTPUT / name
    if target.is_file() and hashlib.md5(target.read_bytes()).hexdigest() == expected:
        print(f"{name}: already downloaded")
        continue
    content = fetch(files[name]["links"]["self"])
    if hashlib.md5(content).hexdigest() != expected:
        raise SystemExit(f"{name}: the checksum doesn't match, so it wasn't saved")
    target.write_bytes(content)
    print(f"{name}: saved {len(content) / 1e6:.1f} MB")
