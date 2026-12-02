"""End-to-end analysis: parse logs -> detect -> posture -> report + audit evidence."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from . import __version__
from .audit import Audit, audit_key, utc_now, verify_chain
from .parsers import iso, parse_path
from .posture_aws import scan_aws
from .posture_host import scan_sshd
from .report import alerts_csv, render_html
from .rules import SEVERITIES, SEV_RANK, attack_matrix, detect, rules_digest

RUN_ID = re.compile(r"[0-9a-f]{32}")
DEFAULT_MAX_EVENTS = 300_000


def _timeline(events, findings):
    stamps = [e["ts"] for e in events if e["ts"]]
    if not stamps:
        return {"bucket_s": 3600, "start": None, "events": [], "hits": {}}
    low, high = min(stamps), max(stamps)
    bucket = max(60, -(-int((high - low) / 120) // 60) * 60)
    start = int(low // bucket) * bucket
    counts = Counter(int(ts // bucket) * bucket for ts in stamps)
    hits = {sev: Counter() for sev in SEVERITIES}
    for finding in findings:
        for minute, n in finding["_minutes"].items():
            hits[finding["severity"]][int(minute // bucket) * bucket] += n
    span = range(start, int(high // bucket) * bucket + bucket, bucket)
    return {"bucket_s": bucket, "start": iso(start),
            "events": [[iso(t), counts.get(t, 0)] for t in span],
            "hits": {sev: [[iso(t), c[t]] for t in span] for sev, c in hits.items() if c}}


def _severity_counts(items):
    counts = {sev: 0 for sev in SEVERITIES}
    for item in items:
        counts[item["severity"]] += 1
    return counts


def analyze(data_dir, files, *, rules, year=None, field_map=None, aws_session=None, aws_regions=None,
            name="", max_events=DEFAULT_MAX_EVENTS, progress=None):
    say = progress or (lambda _m: None)
    data_dir = Path(data_dir)
    run_id = uuid4().hex
    run_dir = data_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    audit = Audit(run_dir / "audit.jsonl", run_id, audit_key())
    created = utc_now()
    audit.record("run.started", tool="falcon-soc", version=__version__, name=name, year=year,
                 field_map=field_map or {}, rules_loaded=len(rules), rules_digest=rules_digest(rules),
                 aws_scan=bool(aws_session))
    events, inputs, warnings, host_findings = [], [], [], []
    for path in map(Path, files):
        say(f"Reading {path.name}")
        if path.name.lower().startswith("sshd_config"):
            found = scan_sshd(path)
            from .parsers import sha256_file
            info = {"file": path.name, "size": path.stat().st_size, "sha256": sha256_file(path),
                    "format": "sshd_config", "lines": 0, "parsed": 0, "errors": 0, "truncated": False,
                    "posture_findings": len(found)}
            host_findings += found
        else:
            room = max_events - len(events)
            if room <= 0:
                warnings.append(f"{path.name}: skipped, event limit ({max_events}) already reached")
                continue
            try:
                parsed, info = parse_path(path, year=year, field_map=field_map, limit=room)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{path.name}: could not be parsed ({type(exc).__name__}: {exc})")
                audit.record("file.failed", file=path.name, error=str(exc))
                continue
            events += parsed
            if info["truncated"]:
                warnings.append(f"{path.name}: truncated at the {max_events} event limit")
            if info["parsed"] == 0 and info["lines"]:
                warnings.append(f"{path.name}: no lines could be parsed; check the format or use a field map")
        inputs.append(info)
        audit.record("file.read", **info)

    events.sort(key=lambda e: e["ts"] or 0)
    say(f"Running {len(rules)} rules over {len(events)} events")
    findings = detect(events, rules)
    audit.record("detect.completed", events=len(events),
                 findings={f["rule_id"]: f["hits"] for f in findings})
    timeline = _timeline(events, findings)

    aws = None
    if aws_session is not None:
        say("Scanning AWS (read-only)")
        try:
            aws = scan_aws(aws_session, aws_regions, progress=say)
        except Exception as exc:  # noqa: BLE001
            aws = {"error": f"{type(exc).__name__}: {exc}", "findings": [], "skipped": [], "checked": [], "account": ""}
            warnings.append(f"AWS scan failed: {aws['error']}")
        if aws.get("skipped"):
            reasons = sorted({x["reason"] for x in aws["skipped"]})[:3]
            warnings.append(f"{len(aws['skipped'])} AWS check(s) could not run ({', '.join(reasons)}); "
                            "the AWS results are incomplete, not clean")
        audit.record("aws.completed", account=aws.get("account", ""), findings=len(aws["findings"]),
                     skipped=len(aws["skipped"]), error=aws.get("error"))
    posture = (aws["findings"] if aws else []) + host_findings
    posture.sort(key=lambda f: -SEV_RANK[f["severity"]])
    if host_findings:
        audit.record("host.completed", findings=len(host_findings))

    matrix = attack_matrix(rules, findings)
    stamps = [e["ts"] for e in events if e["ts"]]
    actions = sorted(
        [{"severity": f["severity"], "source": "detection", "title": f["title"], "action": f["remediation"]}
         for f in findings if f["remediation"]] +
        [{"severity": p["severity"], "source": p["source"], "title": f"{p['title']} ({p['resource']})",
          "action": p["remediation"]} for p in posture],
        key=lambda a: -SEV_RANK[a["severity"]])[:12]
    clean = [{k: v for k, v in f.items() if k != "_minutes"} for f in findings]
    report = {
        "schema_version": 2, "tool": "falcon-soc", "version": __version__, "run_id": run_id,
        "created_at": created, "name": name or "Analysis", "status": "complete", "warnings": warnings,
        "inputs": inputs,
        "summary": {
            "events": len(events), "parse_errors": sum(i["errors"] for i in inputs),
            "time_range": {"first": iso(stamps[0]) if stamps else None, "last": iso(stamps[-1]) if stamps else None},
            "detection_hits": sum(f["hits"] for f in findings), "detection_rules_fired": len(findings),
            "rules_loaded": len(rules), "detections_by_severity": _severity_counts(findings),
            "posture_findings": len(posture), "posture_by_severity": _severity_counts(posture),
            "techniques_observed": sum(1 for t in matrix if t["status"] == "detected"),
            "techniques_covered": len(matrix),
        },
        "detections": clean, "attack": matrix, "timeline": timeline,
        "posture": {"findings": posture, "aws": ({k: v for k, v in aws.items() if k != "findings"} if aws else None)},
        "actions": actions, "rules_digest": rules_digest(rules),
    }
    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    (run_dir / "alerts.csv").write_text(alerts_csv(report), encoding="utf-8")
    (run_dir / "report.html").write_text(render_html(report), encoding="utf-8")
    report_hash = hashlib.sha256(report_path.read_bytes()).hexdigest()
    audit.record("run.closed", status="complete", report_sha256=report_hash, summary=report["summary"])
    (run_dir / "manifest.json").write_text(json.dumps(
        {"run_id": run_id, "report_sha256": report_hash, "audit_head": audit.head, "audit_records": audit.seq,
         "mac": "hmac-sha256" if audit.key else "sha256"}, indent=1), encoding="utf-8")
    return report


# --------------------------------------------------------------------- run storage
def run_dir_for(data_dir, run_id):
    if not RUN_ID.fullmatch(run_id or ""):
        raise ValueError("invalid run id")
    path = Path(data_dir) / "runs" / run_id
    if not path.is_dir():
        raise FileNotFoundError(run_id)
    return path


def verify_run(run_dir):
    run_dir = Path(run_dir)
    ok, message = verify_chain(run_dir / "audit.jsonl", audit_key())
    try:
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        current = hashlib.sha256((run_dir / "report.json").read_bytes()).hexdigest()
    except (OSError, ValueError):
        return {"ok": False, "message": "manifest or report missing", "report_matches": False}
    matches = current == manifest.get("report_sha256")
    if ok:
        ok2, message2 = verify_chain(run_dir / "audit.jsonl", audit_key(), manifest.get("audit_head"))
        ok, message = ok2, message2
    if not matches:
        ok, message = False, "report.json was modified after the analysis"
    return {"ok": ok, "message": message, "report_matches": matches, "head": manifest.get("audit_head")}


def list_runs(data_dir):
    base = Path(data_dir) / "runs"
    runs = []
    for path in base.glob("*/report.json") if base.is_dir() else []:
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            runs.append({"run_id": report["run_id"], "name": report.get("name", ""), "created_at": report["created_at"],
                         "summary": report["summary"]})
        except (OSError, ValueError, KeyError):
            continue
    return sorted(runs, key=lambda r: r["created_at"], reverse=True)


def load_run(data_dir, run_id):
    run_dir = run_dir_for(data_dir, run_id)
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    report["integrity"] = verify_run(run_dir)
    return report
