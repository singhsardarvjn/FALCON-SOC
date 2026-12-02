"""Command-line interface."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analysis import analyze, list_runs, run_dir_for, verify_run
from .rules import SEV_RANK, SEVERITIES, RuleError, load_rules, public_rule
from .server import parse_field_map, serve
from .validate import validate_rules

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = ROOT / "data"
SAMPLES = ROOT / "samples"


def add_common(p):
    p.add_argument("--data", type=Path, default=DEFAULT_DATA, help="where runs are stored (default: ./data)")
    p.add_argument("--rules", action="append", default=[], metavar="PATH", help="extra rule file or folder (repeatable)")


def build_parser():
    parser = argparse.ArgumentParser(prog="falcon", description="Falcon SOC: log detection and cloud posture review")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("serve", help="start the dashboard at http://localhost:8000")
    add_common(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--allow-host", action="append", default=[], help="extra Host header value (host:port)")
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--verbose", action="store_true")

    p = sub.add_parser("analyze", help="analyze log files/folders (and optionally scan AWS)")
    add_common(p)
    p.add_argument("paths", nargs="*", type=Path)
    p.add_argument("--year", type=int, help="year for syslog lines that have no year (default: current)")
    p.add_argument("--map", action="append", default=[], metavar="FIELD=PATH",
                   help="map a JSON/CSV column, e.g. --map user=actor.name --map src_ip=client.ip")
    p.add_argument("--aws", action="store_true", help="also run the read-only AWS posture scan")
    p.add_argument("--profile", help="AWS profile name")
    p.add_argument("--regions", help="comma-separated AWS regions (default: all enabled)")
    p.add_argument("--name", default="")
    p.add_argument("--max-events", type=int, default=300000)
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at or above this severity")

    p = sub.add_parser("validate-rules", help="run every rule's self-tests")
    add_common(p)
    p = sub.add_parser("list-rules", help="show loaded rules")
    add_common(p)
    p = sub.add_parser("verify", help="verify a run's audit chain and report hash")
    add_common(p)
    p.add_argument("run", help="run id or path to a run folder")
    p = sub.add_parser("runs", help="list stored runs")
    add_common(p)
    p = sub.add_parser("demo", help="analyze the bundled synthetic sample logs and open the dashboard")
    add_common(p)
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--no-browser", action="store_true")
    return parser


def expand(paths):
    files = []
    for path in paths:
        if path.is_dir():
            files += sorted(p for p in path.rglob("*") if p.is_file() and not p.name.startswith("."))
        elif path.is_file():
            files.append(path)
        else:
            raise SystemExit(f"path not found: {path}")
    return files


def print_report(report, data):
    s = report["summary"]
    d, p = s["detections_by_severity"], s["posture_by_severity"]
    print(f"\nRun {report['run_id']}")
    print(f"  Events analysed : {s['events']} ({s['parse_errors']} unparsed lines)")
    print(f"  Detections      : critical {d['critical']} | high {d['high']} | medium {d['medium']} | low {d['low']}"
          f"   ({s['detection_rules_fired']} of {s['rules_loaded']} rules fired)")
    print(f"  Posture findings: critical {p['critical']} | high {p['high']} | medium {p['medium']} | low {p['low']}")
    for w in report["warnings"]:
        print(f"  WARNING: {w}")
    for f in report["detections"][:10]:
        print(f"   [{f['severity'].upper():8}] {f['title']}  (x{f['hits']}, {f['attack']['id']})")
    print(f"  Report: {Path(data) / 'runs' / report['run_id'] / 'report.html'}")


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
    except RuleError as exc:
        print(f"Rule error: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "serve":
        return serve(args.data, rules, args.host, args.port, not args.no_browser, args.allow_host, args.verbose) or 0
    if args.cmd == "list-rules":
        for r in rules:
            print(f"{r['id']:14} {r['severity']:8} {r['attack']['id']:10} {r['title']}")
        print(f"{len(rules)} rules")
        return 0
    if args.cmd == "validate-rules":
        results = validate_rules(rules)
        for r in results:
            print(f"{r['status'].upper():8} {r['id']:14} {r['title']}" + ("" if r["status"] == "pass" else f"  -> {r['detail']}"))
        bad = [r for r in results if r["status"] in ("fail", "error")]
        print(f"{len(results) - len(bad)}/{len(results)} rules OK")
        return 1 if bad else 0
    if args.cmd == "runs":
        for r in list_runs(args.data):
            print(f"{r['run_id']}  {r['created_at']}  {r['name']}  events={r['summary']['events']}")
        return 0
    if args.cmd == "verify":
        target = Path(args.run)
        run_dir = target if target.is_dir() else run_dir_for(args.data, args.run)
        result = verify_run(run_dir)
        print(("VERIFIED: " if result["ok"] else "FAILED: ") + result["message"])
        return 0 if result["ok"] else 1
    if args.cmd == "demo":
        report = analyze(args.data, expand([SAMPLES]), rules=rules, year=2026, name="Sample data (synthetic)")
        print_report(report, args.data)
        return serve(args.data, rules, "127.0.0.1", args.port, not args.no_browser) or 0
    # analyze
    if not args.paths and not args.aws:
        print("Give at least one log file/folder, or --aws.", file=sys.stderr)
        return 2
    field_map = parse_field_map(",".join(args.map))
    session = None
    if args.aws:
        from .posture_aws import make_session
        try:
            session = make_session(args.profile)
        except RuntimeError as exc:
            print(exc, file=sys.stderr)
            return 2
    report = analyze(args.data, expand(args.paths), rules=rules, year=args.year, field_map=field_map,
                     aws_session=session, aws_regions=[r for r in (args.regions or "").split(",") if r] or None,
                     name=args.name, max_events=args.max_events, progress=lambda m: print(f"  {m}", file=sys.stderr))
    print_report(report, args.data)
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        worst = max([SEV_RANK[f["severity"]] for f in report["detections"]] +
                    [SEV_RANK[p["severity"]] for p in report["posture"]["findings"]] + [-1])
        return 1 if worst >= floor else 0
    return 0
