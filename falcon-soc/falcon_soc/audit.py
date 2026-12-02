"""Tamper-evident audit log: each record includes the hash of the previous one.

Set FALCON_AUDIT_KEY (any secret string) before running to sign records with HMAC-SHA256.
Anyone who can rewrite the whole log AND does not know the key can still rebuild a plain
SHA-256 chain, so for real evidentiary value use the key and store the final hash elsewhere.
"""
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone

ZERO = "0" * 64


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False, default=str)


def audit_key():
    value = os.environ.get("FALCON_AUDIT_KEY", "")
    return value.encode("utf-8") if value else None


def _mac(payload, key):
    data = canonical(payload).encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


class Audit:
    def __init__(self, path, run_id, key=None):
        self.path, self.run_id, self.key = path, run_id, key
        self.head, self.seq = ZERO, 0

    def record(self, event, **details):
        row = {"schema_version": 1, "run_id": self.run_id, "seq": self.seq + 1, "timestamp": utc_now(),
               "event": event, "details": details, "prev_hash": self.head,
               "mac": "hmac-sha256" if self.key else "sha256"}
        row["hash"] = _mac(row, self.key)
        with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(canonical(row) + "\n")
        self.head, self.seq = row["hash"], row["seq"]


def verify_chain(path, key=None, expected_head=None):
    """Return (ok, message)."""
    previous, run_id, last_event = ZERO, None, None
    try:
        with open(path, encoding="utf-8") as handle:
            for seq, line in enumerate(handle, 1):
                row = json.loads(line)
                if last_event == "run.closed":
                    return False, "records found after run.closed"
                claimed = row.pop("hash")
                if row.get("mac") == "hmac-sha256" and not key:
                    return False, "log is HMAC-signed; set FALCON_AUDIT_KEY to verify"
                if row.get("mac") not in ("sha256", "hmac-sha256"):
                    return False, f"record {seq}: unknown mac type"
                if row["seq"] != seq or row["prev_hash"] != previous:
                    return False, f"record {seq}: chain broken"
                if not hmac.compare_digest(_mac(row, key if row["mac"] == "hmac-sha256" else None), claimed):
                    return False, f"record {seq}: hash mismatch (modified)"
                if seq == 1:
                    run_id = row["run_id"]
                    if not re.fullmatch(r"[0-9a-f]{32}", run_id) or row["event"] != "run.started":
                        return False, "log does not start with a valid run.started record"
                if row["run_id"] != run_id:
                    return False, f"record {seq}: run id changed"
                previous, last_event = claimed, row["event"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return False, f"unreadable log ({type(exc).__name__})"
    if last_event != "run.closed":
        return False, "log is incomplete (no run.closed record)"
    if expected_head and previous != expected_head:
        return False, "final hash does not match the trusted value"
    return True, "chain verified"
