"""The command line. Run:  python -m analyser --help"""
import argparse
import sys
from pathlib import Path

from . import cyberlab, database, parser, report

PROJECT = Path(__file__).parent.parent
SAMPLE_LOG = PROJECT / "sample" / "cowrie-sample.json"
SAMPLE_DB = PROJECT / "data" / "sample.db"
REAL_DB = PROJECT / "data" / "attacks.db"
CYBERLAB_LOGS = PROJECT / "data" / "cyberlab"
CYBERLAB_DB = PROJECT / "data" / "cyberlab.db"
SAMPLE_NOTE = "Made-up sample data. These are not real attacks."
CYBERLAB_NOTE = ("Real attacks from May 2019, recorded by the CyberLab honeynet project (CC BY 4.0). "
                 "IP addresses are replaced with codes.")


def import_logs(db_path, logs, read=parser.read_events):
    db = database.connect(db_path)
    bad = []
    try:
        for log in logs:
            added = database.save_events(
                db, read(log, lambda number, error: bad.append((log, number, error))))
            print(f"{log}: saved {added:,} new records")
    finally:
        db.close()
    for log, number, error in bad[:5]:
        print(f"Skipped record {number} in {log.name}: {error}", file=sys.stderr)
    if len(bad) > 5:
        print(f"...and {len(bad) - 5} more skipped records", file=sys.stderr)


def read_cyberlab(path, on_bad_line=None):
    return parser.parse_lines(cyberlab.read_lines(path, on_bad_line), on_bad_line)


def main(argv=None):
    # Attackers can send characters this screen can't show. Print ? instead.
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")
    cli = argparse.ArgumentParser(prog="python -m analyser", description=__doc__)
    source = cli.add_mutually_exclusive_group()
    source.add_argument("--sample", action="store_true",
                        help="use the made-up sample data instead of your own logs")
    source.add_argument("--cyberlab", action="store_true",
                        help="use the real CyberLab logs (run tools/download_cyberlab.py first)")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("import", help="read Cowrie logs into the database") \
        .add_argument("logs", nargs="*", type=Path, help="cowrie.json files")
    commands.add_parser("report", help="write a Markdown report") \
        .add_argument("output", nargs="?", type=Path, help="file to write (default: screen)")
    commands.add_parser("web", help="open the dashboard on this computer") \
        .add_argument("--port", type=int, default=5000)
    args = cli.parse_args(argv)
    db_path, note = REAL_DB, None
    if args.sample:
        db_path, note = SAMPLE_DB, SAMPLE_NOTE
    elif args.cyberlab:
        db_path, note = CYBERLAB_DB, CYBERLAB_NOTE

    if args.command == "import":
        logs = args.logs
        if (args.sample or args.cyberlab) and logs:
            cli.error("--sample and --cyberlab choose the logs for you, so don't name a file")
        if args.sample:
            logs = [SAMPLE_LOG]
        elif args.cyberlab:
            logs = sorted(CYBERLAB_LOGS.glob("cyberlab_*.json.gz"))
            if not logs:
                cli.error("run tools/download_cyberlab.py first")
        if not logs:
            cli.error("name at least one cowrie.json file, or use --sample")
        missing = [str(log) for log in logs if not log.is_file()]
        if missing:
            cli.error("file not found: " + ", ".join(missing))
        import_logs(db_path, logs, read_cyberlab if args.cyberlab else parser.read_events)
        return

    if not db_path.is_file():
        cli.error("there is no data yet. Run the import command first")
    if args.command == "report":
        db = database.connect(db_path)
        try:
            text = report.build_report(db, note)
        finally:
            db.close()
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(f"Wrote {args.output}")
        else:
            print(text)
    else:
        from .web import create_app
        # 127.0.0.1 means only this computer can open the dashboard.
        create_app(db_path, note).run(host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
