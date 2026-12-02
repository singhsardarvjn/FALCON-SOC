"""Rule self-tests: every rule ships positive and negative samples that run through the
real parsers and the real engine. A rule that fails its own test is reported as broken.

Test spec (inside a rule):  "tests": {"format": "auth|web|cloudtrail|windows",
                                       "positive": [...], "negative": [...]}
 - auth / web:  a log line (string) or {"line": "...", "repeat": N}
 - cloudtrail:  {"record": {partial CloudTrail record}, "repeat": N, "t": seconds}
 - windows:     {"eid": 4625, "ip": "", "user": "", "cmd": "", "msg": "", "repeat": N, "t": seconds}
"""
import csv
import io
import json
from datetime import datetime, timedelta, timezone

from .parsers import parse_lines
from .rules import detect

BASE_TIME = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
CT_BASE = {"userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"},
           "eventSource": "test.amazonaws.com", "sourceIPAddress": "198.51.100.9", "awsRegion": "us-east-1"}
WIN_HEADER = ["TimeCreated", "EventId", "Computer", "UserName", "RemoteHost", "ExecutableInfo", "Message"]
PARSER_FOR = {"auth": "syslog", "web": "web", "cloudtrail": "jsonl", "windows": "csv"}


def _stamp(offset):
    return (BASE_TIME + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_lines(fmt, items):
    lines = []
    if fmt in ("auth", "web"):
        for item in items:
            if isinstance(item, str):
                lines.append(item)
            else:
                lines += [item["line"]] * item.get("repeat", 1)
    elif fmt == "cloudtrail":
        for item in items:
            record = {**CT_BASE, **item["record"], "eventTime": _stamp(item.get("t", 0))}
            lines += [json.dumps(record)] * item.get("repeat", 1)
    elif fmt == "windows":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(WIN_HEADER)
        for item in items:
            row = [_stamp(item.get("t", 0)), item["eid"], "HOST1", item.get("user", ""),
                   item.get("ip", ""), item.get("cmd", ""), item.get("msg", "")]
            for _ in range(item.get("repeat", 1)):
                writer.writerow(row)
        lines = buffer.getvalue().splitlines()
    else:
        raise ValueError(f"unknown test format {fmt!r}")
    return lines


def _fires(rule, fmt, items):
    lines = build_lines(fmt, items)
    events, _ = parse_lines(lines, PARSER_FOR[fmt], year=2026)
    events = sorted(events, key=lambda e: e["ts"] or 0)
    return bool(detect(events, [rule]))


def validate_rules(rules):
    results = []
    for rule in rules:
        tests = rule.get("tests")
        if not tests:
            results.append({"id": rule["id"], "title": rule["title"], "status": "untested",
                            "detail": "no self-tests defined"})
            continue
        try:
            fmt = tests["format"]
            positive = _fires(rule, fmt, tests.get("positive", []))
            negative = _fires(rule, fmt, tests.get("negative", []))
        except Exception as exc:  # a malformed test must not hide other results
            results.append({"id": rule["id"], "title": rule["title"], "status": "error", "detail": str(exc)})
            continue
        problems = []
        if tests.get("positive") and not positive:
            problems.append("did not fire on its positive sample")
        if tests.get("negative") and negative:
            problems.append("fired on its negative sample")
        results.append({"id": rule["id"], "title": rule["title"],
                        "status": "fail" if problems else "pass", "detail": "; ".join(problems) or "ok"})
    return results
