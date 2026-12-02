"""Log parsers: turn real log files into normalized events (standard library only).

Supported: Linux auth/syslog, web access logs (Apache/Nginx combined), AWS CloudTrail
(JSON / JSONL / .gz), generic JSON / JSONL / CSV (Windows event exports, Winlogbeat,
EvtxECmd, most SIEM exports). Field names inside ``event["fields"]`` are lowercased.
"""
import csv
import gzip
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

UTC = timezone.utc
MAX_FIELD = 2000
MAX_DEPTH = 12


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iso(ts):
    return None if ts is None else datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- time
_DATE_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p",
                 "%m/%d/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%d/%m/%Y %H:%M:%S")


def parse_ts(value):
    """Return a UTC epoch float, or None when the value is not a recognizable time."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e14:
            number /= 1e6
        elif number > 1e11:
            number /= 1000.0
        return number if number > 0 else None
    text = str(value).strip()
    ms = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", text)
    if ms:
        return parse_ts(int(ms.group(1)))
    if re.fullmatch(r"\d{9,16}(\.\d+)?", text):
        return parse_ts(float(text))
    candidate = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    dt = None
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in _DATE_FORMATS:
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


# ------------------------------------------------------------------------- events
def _trunc(value):
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD]


def flatten(obj, prefix="", out=None, depth=0):
    """Flatten nested JSON into {'dotted.lowercase.key': 'string'}."""
    out = {} if out is None else out
    if depth > MAX_DEPTH:
        out[prefix.lower()] = _trunc(json.dumps(obj, default=str))
    elif isinstance(obj, dict):
        for key, value in obj.items():
            flatten(value, f"{prefix}.{key}" if prefix else str(key), out, depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 50:
            out[prefix.lower()] = _trunc(json.dumps(obj, default=str))
        else:
            for index, value in enumerate(obj):
                flatten(value, f"{prefix}.{index}", out, depth + 1)
    elif obj is not None:
        if isinstance(obj, bool):
            obj = "true" if obj else "false"
        out[prefix.lower()] = _trunc(obj)
    return out


def make_event(source, ts, fields, *, host="", user="", src_ip="", action="",
               outcome="unknown", message="", file="", line=0):
    return {
        "source": source, "ts": ts, "host": str(host or ""), "user": str(user or ""),
        "src_ip": str(src_ip or ""), "action": "" if action is None else str(action),
        "outcome": outcome, "message": (message or "")[:500], "fields": fields,
        "file": file, "line": line,
    }


# --------------------------------------------------------------------- syslog/auth
BSD = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d\d:\d\d:\d\d)\s+"
                 r"(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
ISO_SYSLOG = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
                        r"(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
AUTH_PROGS = {"sshd", "sudo", "su", "useradd", "usermod", "userdel", "groupadd", "crontab", "passwd", "login"}


def interpret_syslog(prog, msg):
    out = {"action": "log", "outcome": "unknown", "user": "", "src_ip": "", "fields": {}}
    p = prog.lower()
    if p == "sshd":
        m = SSH_FAIL.search(msg)
        if m:
            out.update(action="ssh_login", outcome="failure", user=m.group(2), src_ip=m.group(3))
            out["fields"].update(auth_method=m.group(1), port=m.group(4))
            return out
        m = SSH_OK.search(msg)
        if m:
            out.update(action="ssh_login", outcome="success", user=m.group(2), src_ip=m.group(3))
            out["fields"].update(auth_method=m.group(1), port=m.group(4))
            return out
        m = SSH_INVALID.search(msg)
        if m:
            out.update(action="ssh_invalid_user", outcome="failure", user=m.group(1), src_ip=m.group(2))
    elif p == "sudo":
        if "authentication failure" in msg or "incorrect password attempt" in msg:
            who = re.search(r"\buser=(\S+)", msg) or re.match(r"\s*(\S+)\s*:", msg)
            out.update(action="sudo_failure", outcome="failure", user=who.group(1) if who else "")
        else:
            m = re.match(r"\s*(\S+)\s*:\s*(.*)$", msg)
            command = re.search(r"COMMAND=(.*)$", m.group(2)) if m else None
            if m and command:
                target = re.search(r"USER=(\S+)", m.group(2))
                out.update(action="sudo", outcome="success", user=m.group(1))
                out["fields"].update(command=command.group(1).strip(), target_user=target.group(1) if target else "")
    elif p == "useradd":
        m = re.search(r"new user: name=([^,\s]+)", msg)
        if m:
            out.update(action="user_added", user=m.group(1))
    elif p == "usermod":
        m = re.search(r"add '([^']+)' to (?:shadow )?group '([^']+)'", msg)
        if m:
            out.update(action="group_member_added", user=m.group(1))
            out["fields"]["group"] = m.group(2)
    elif p == "userdel":
        m = re.search(r"delete user '([^']+)'", msg)
        if m:
            out.update(action="user_deleted", user=m.group(1))
    elif p == "crontab":
        m = re.search(r"\((\S+)\) REPLACE", msg)
        if m:
            out.update(action="crontab_modified", user=m.group(1))
    return out


def _bsd_ts(mon, day, hms, year, now):
    try:
        base = datetime.strptime(f"{year or now.year} {mon} {int(day)} {hms}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return None
    ts = base.timestamp()
    if year is None and ts > now.timestamp() + 86400:  # December log read in January
        ts = base.replace(year=base.year - 1).timestamp()
    return ts


def iter_syslog(lines, ctx):
    now = datetime.now(UTC)
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        ctx["stats"]["lines"] += 1
        m = BSD.match(line)
        if m:
            ts = _bsd_ts(m["mon"], m["day"], m["hms"], ctx["year"], now)
        else:
            m = ISO_SYSLOG.match(line)
            ts = parse_ts(m["ts"]) if m else None
        if not m or ts is None:
            ctx["stats"]["errors"] += 1
            continue
        info = interpret_syslog(m["prog"], m["msg"])
        fields = {"program": m["prog"].lower(), "pid": m["pid"] or ""}
        fields.update(info["fields"])
        source = "auth" if m["prog"].lower() in AUTH_PROGS else "syslog"
        ctx["stats"]["parsed"] += 1
        yield make_event(source, ts, fields, host=m["host"], user=info["user"], src_ip=info["src_ip"],
                         action=info["action"], outcome=info["outcome"], message=line,
                         file=ctx["file"], line=number)


# ------------------------------------------------------------------------ web logs
ACCESS = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
                    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def iter_web(lines, ctx):
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        ctx["stats"]["lines"] += 1
        m = ACCESS.match(line)
        ts = parse_ts(m["time"]) if m else None
        if not m or ts is None:
            ctx["stats"]["errors"] += 1
            continue
        path = m["path"]
        decoded = unquote(unquote(path))
        status = int(m["status"])
        fields = {"method": m["method"], "path": path, "path_decoded": decoded[:MAX_FIELD], "status": str(status),
                  "user_agent": m["ua"] or "", "referer": m["ref"] or ""}
        ctx["stats"]["parsed"] += 1
        yield make_event("web", ts, fields, user="" if m["user"] == "-" else m["user"], src_ip=m["ip"],
                         action="http_request", outcome="failure" if status >= 400 else "success",
                         message=line, file=ctx["file"], line=number)


# -------------------------------------------------------------- JSON / CSV / cloud
CANON = {
    "ts": ("@timestamp", "timestamp", "timecreated", "time", "eventtime", "timegenerated", "datetime",
           "date", "ts", "_time", "utctime", "event.created"),
    "host": ("host.name", "host", "hostname", "computer", "computername", "winlog.computer_name",
             "machinename", "device"),
    "user": ("user.name", "user", "username", "targetusername", "winlog.event_data.targetusername",
             "subjectusername", "account", "accountname", "actor"),
    "src_ip": ("source.ip", "src_ip", "source_ip", "srcip", "ipaddress", "winlog.event_data.ipaddress",
               "client_ip", "clientip", "remote_addr", "sourceipaddress", "c-ip", "remotehost", "src", "ip"),
    "action": ("event.action", "action", "eventname", "activity", "operation", "event"),
    "message": ("message", "msg", "log", "description", "raw"),
    "outcome": ("event.outcome", "outcome", "result", "status"),
}
EXTRA = {
    "eventid": ("eventid", "event_id", "eventcode", "winlog.event_id", "event.code"),
    "commandline": ("commandline", "winlog.event_data.commandline", "process.command_line", "executableinfo"),
    "targetusername": ("targetusername", "winlog.event_data.targetusername"),
    "logontype": ("logontype", "winlog.event_data.logontype"),
    "servicename": ("servicename", "winlog.event_data.servicename"),
}
WIN_SRC_IP = re.compile(r"Source Network Address:\s*([0-9A-Fa-f:.]+|-)")
WIN_ACCOUNT = re.compile(r"Account Name:\s*(\S+)")
FAIL_WORDS = ("fail", "denied", "error", "invalid", "unauthorized", "reject", "block", "refus")
OK_WORDS = ("success", "allow", "accept", "granted", "permit")


def _norm_outcome(value):
    text = str(value).lower()
    if any(word in text for word in FAIL_WORDS):
        return "failure"
    if text == "ok" or any(word in text for word in OK_WORDS):
        return "success"
    return "unknown"


def _pick(flat, names):
    for name in names:
        value = flat.get(name)
        if value not in (None, ""):
            return value
    return ""


def from_generic(obj, ctx, number):
    flat = flatten(obj)
    fmap = ctx["fmap"]

    def names(canon, table):
        extra = [fmap[canon]] if canon in fmap else []
        return extra + list(table[canon])

    ts = None
    for name in names("ts", CANON):
        ts = parse_ts(flat.get(name))
        if ts is not None:
            break
    for key, candidates in EXTRA.items():
        if key not in flat:
            value = _pick(flat, candidates)
            if value:
                flat[key] = value
    eventid = flat.get("eventid", "")
    message = _pick(flat, names("message", CANON)) or json.dumps(obj, default=str)
    if eventid in ("4624", "4625"):  # Windows text exports hide these inside the message
        if not _pick(flat, names("src_ip", CANON)):
            m = WIN_SRC_IP.search(message)
            if m and m.group(1) not in ("-", "::1", "127.0.0.1"):
                flat["ipaddress"] = m.group(1)
        if not _pick(flat, names("user", CANON)):
            names_found = [n for n in WIN_ACCOUNT.findall(message) if n not in ("-", "")]
            if names_found:
                flat["targetusername"] = names_found[-1]  # the 2nd "Account Name" is the target account
    action = eventid or _pick(flat, names("action", CANON))
    outcome = _norm_outcome(_pick(flat, names("outcome", CANON)))
    if eventid == "4625":
        outcome = "failure"
    elif eventid == "4624":
        outcome = "success"
    ctx["stats"]["parsed"] += 1
    return make_event("windows" if eventid else "generic", ts, flat,
                      host=_pick(flat, names("host", CANON)), user=_pick(flat, names("user", CANON)),
                      src_ip=_pick(flat, names("src_ip", CANON)), action=action, outcome=outcome,
                      message=message, file=ctx["file"], line=number)


_CT_DROP = ("tlsdetails", "requestid", "eventversion", "recipientaccountid")


def from_cloudtrail(obj, ctx, number):
    flat = flatten(obj)
    for key in [k for k in flat if k.startswith(_CT_DROP)]:
        del flat[key]
    ident = obj.get("userIdentity") if isinstance(obj.get("userIdentity"), dict) else {}
    user = ident.get("arn") or ident.get("userName") or ident.get("principalId") or ident.get("type") or ""
    response = obj.get("responseElements") if isinstance(obj.get("responseElements"), dict) else {}
    failed = bool(obj.get("errorCode")) or (obj.get("eventName") == "ConsoleLogin" and response.get("ConsoleLogin") == "Failure")
    flat["req_json"] = _trunc(json.dumps(obj.get("requestParameters") or {}, separators=(",", ":"), default=str))
    name = obj.get("eventName", "")
    ctx["stats"]["parsed"] += 1
    return make_event("cloudtrail", parse_ts(obj.get("eventTime")), flat, host=obj.get("awsRegion", ""),
                      user=user, src_ip=obj.get("sourceIPAddress", ""), action=name,
                      outcome="failure" if failed else "success",
                      message=f"{obj.get('eventSource', '')} {name} by {user} {obj.get('errorCode', '')}".strip(),
                      file=ctx["file"], line=number)


def event_from_obj(obj, ctx, number):
    if not isinstance(obj, dict):
        ctx["stats"]["errors"] += 1
        return None
    if "eventSource" in obj and "eventName" in obj:
        return from_cloudtrail(obj, ctx, number)
    return from_generic(obj, ctx, number)


def iter_jsonl(lines, ctx):
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        ctx["stats"]["lines"] += 1
        try:
            obj = json.loads(line)
        except ValueError:
            ctx["stats"]["errors"] += 1
            continue
        event = event_from_obj(obj, ctx, number)
        if event:
            yield event


def iter_csv(lines, ctx):
    lines = iter(lines)
    first = next(lines, None)
    if first is None:
        return
    delimiter = "\t" if "\t" in first and "," not in first else ","
    reader = csv.DictReader(_chain(first, lines), delimiter=delimiter)
    for number, row in enumerate(reader, 2):
        ctx["stats"]["lines"] += 1
        obj = {k: v for k, v in row.items() if k and isinstance(v, str)}
        event = event_from_obj(obj, ctx, number)
        if event:
            yield event


def _chain(first, rest):
    yield first
    yield from rest


def iter_json_value(value, ctx):
    items = value.get("Records") if isinstance(value, dict) and isinstance(value.get("Records"), list) else \
        value if isinstance(value, list) else [value]
    for number, obj in enumerate(items, 1):
        ctx["stats"]["lines"] += 1
        event = event_from_obj(obj, ctx, number)
        if event:
            yield event


ITERATORS = {"syslog": iter_syslog, "web": iter_web, "jsonl": iter_jsonl, "csv": iter_csv}


def make_ctx(file="", year=None, field_map=None):
    fmap = {k: str(v).lower() for k, v in (field_map or {}).items()}
    return {"file": file, "year": year, "fmap": fmap, "stats": {"lines": 0, "parsed": 0, "errors": 0}}


def parse_lines(lines, fmt, *, file="", year=None, field_map=None):
    """Parse an iterable of text lines. Used for files and for rule self-tests."""
    if fmt not in ITERATORS:
        raise ValueError(f"unknown format {fmt!r}; choose from {sorted(ITERATORS)}")
    ctx = make_ctx(file, year, field_map)
    return ITERATORS[fmt](lines, ctx), ctx["stats"]


# --------------------------------------------------------------------------- files
def _text_encoding(path):
    """utf-8 (BOM removed) by default; UTF-16 when the file starts with a UTF-16 BOM (PowerShell '>' output)."""
    with open(path, "rb") as handle:
        head = handle.read(4)
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    return "utf-8-sig"


def open_text(path):
    if str(path).lower().endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8-sig", errors="replace")
    return open(path, "r", encoding=_text_encoding(path), errors="replace", newline="")


def sniff_format(path):
    with open_text(path) as handle:
        sample = []
        for line in handle:
            if line.strip():
                sample.append(line)
            if len(sample) >= 30:
                break
    if not sample:
        return "syslog"
    first = sample[0].lstrip()
    if first.startswith("["):
        return "jsonfile"
    if first.startswith("{"):
        return "jsonl"
    if sum(1 for line in sample if ACCESS.match(line)) * 2 >= len(sample):
        return "web"
    delimiter = "\t" if "\t" in first and "," not in first else ","
    header = {c.strip().strip('"').lower() for c in first.split(delimiter)}
    hints = {"timestamp", "time", "timecreated", "eventid", "event_id", "src_ip", "source.ip", "username",
             "user", "message", "eventname", "@timestamp"}
    if len(header) >= 3 and len(header & hints) >= 2 and not BSD.match(first) and not ISO_SYSLOG.match(first):
        return "csv"
    return "syslog"


def parse_path(path, fmt="auto", *, year=None, field_map=None, limit=None):
    """Parse one file. Returns (events, info). ``limit`` caps events kept in memory."""
    path = Path(path)
    base = path.name.lower()
    base = base[:-3] if base.endswith(".gz") else base
    info = {"file": path.name, "size": path.stat().st_size, "sha256": sha256_file(path),
            "format": None, "lines": 0, "parsed": 0, "errors": 0, "truncated": False}
    if fmt == "auto":
        if base.endswith((".csv", ".tsv")):
            fmt = "csv"
        elif base.endswith(".json"):
            fmt = "jsonfile"
        elif base.endswith((".jsonl", ".ndjson")):
            fmt = "jsonl"
        else:
            fmt = sniff_format(path)
    ctx = make_ctx(path.name, year, field_map)
    events = []

    def collect(iterator):
        for event in iterator:
            if limit is not None and len(events) >= limit:
                info["truncated"] = True
                break
            events.append(event)

    if fmt == "jsonfile":
        try:
            with open_text(path) as handle:
                value = json.load(handle)
            collect(iter_json_value(value, ctx))
        except ValueError:
            ctx["stats"].update(lines=0, parsed=0, errors=0)
            events.clear()
            fmt = "jsonl"
    if fmt != "jsonfile":
        if fmt not in ITERATORS:
            raise ValueError(f"unknown format {fmt!r}")
        with open_text(path) as handle:
            collect(ITERATORS[fmt](handle, ctx))
    info.update(format=fmt, **ctx["stats"])
    return events, info
