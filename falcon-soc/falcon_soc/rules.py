"""Detection rules (JSON, Sigma-style) and the engine that runs them over real events.

A rule is a JSON object. Minimal example::

  {"id": "ORG-001", "title": "Root SSH login", "severity": "high",
   "attack": {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"},
   "logsource": ["auth"],
   "match": {"all": [{"field": "action", "op": "eq", "value": "ssh_login"},
                     {"field": "user", "op": "eq", "value": "root"}]}}

Rule kinds: plain ``match``; ``match`` + ``threshold`` (count / distinct within a window,
grouped by fields); or ``sequence`` (N events of one kind followed by an event of another
for the same group). Field names are case-insensitive.
"""
import hashlib
import json
import re
from collections import Counter, deque
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {name: index for index, name in enumerate(SEVERITIES)}
TOP_FIELDS = {"source", "host", "user", "src_ip", "action", "outcome", "message", "file"}
OPS = {"eq", "ne", "in", "not_in", "contains", "icontains", "contains_any", "icontains_any", "startswith",
       "endswith", "regex", "exists", "gt", "ge", "lt", "le"}
BUILTIN_DIR = Path(__file__).resolve().parent / "rules"


class RuleError(ValueError):
    pass


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _getter(field):
    if field in TOP_FIELDS:
        return lambda ev: ev.get(field)
    return lambda ev: ev["fields"].get(field)


def make_condition(cond, where):
    if not isinstance(cond, dict) or "field" not in cond or "op" not in cond:
        raise RuleError(f"{where}: every condition needs 'field' and 'op'")
    field, op, value = str(cond["field"]).lower(), cond["op"], cond.get("value")
    if op not in OPS:
        raise RuleError(f"{where}: unknown op {op!r}")
    get = _getter(field)
    if op == "exists":
        want = True if value is None else bool(value)
        return lambda ev: (get(ev) not in (None, "")) == want
    if op in ("in", "not_in", "contains_any", "icontains_any"):
        if not isinstance(value, list) or not value:
            raise RuleError(f"{where}: op {op!r} needs a non-empty list value")
    elif value is None:
        raise RuleError(f"{where}: op {op!r} needs a value")
    if op in ("in", "not_in"):
        options = {str(v) for v in value}
        if op == "in":
            return lambda ev: (get(ev) is not None) and str(get(ev)) in options
        return lambda ev: get(ev) is None or str(get(ev)) not in options
    if op == "contains_any":
        needles = [str(v) for v in value]
        return lambda ev: (get(ev) is not None) and any(n in str(get(ev)) for n in needles)
    if op == "icontains_any":
        needles = [str(v).lower() for v in value]
        return lambda ev: (get(ev) is not None) and any(n in str(get(ev)).lower() for n in needles)
    text = str(value)
    if op == "eq":
        return lambda ev: get(ev) is not None and str(get(ev)) == text
    if op == "ne":
        return lambda ev: get(ev) is None or str(get(ev)) != text
    if op == "contains":
        return lambda ev: get(ev) is not None and text in str(get(ev))
    if op == "icontains":
        low = text.lower()
        return lambda ev: get(ev) is not None and low in str(get(ev)).lower()
    if op == "startswith":
        return lambda ev: get(ev) is not None and str(get(ev)).startswith(text)
    if op == "endswith":
        return lambda ev: get(ev) is not None and str(get(ev)).endswith(text)
    if op == "regex":
        try:
            pattern = re.compile(text, re.I | re.S)
        except re.error as exc:
            raise RuleError(f"{where}: bad regex: {exc}") from exc
        return lambda ev: get(ev) is not None and pattern.search(str(get(ev))) is not None
    number = _number(value)
    if number is None:
        raise RuleError(f"{where}: op {op!r} needs a numeric value")
    compare = {"gt": lambda a, b: a > b, "ge": lambda a, b: a >= b,
               "lt": lambda a, b: a < b, "le": lambda a, b: a <= b}[op]

    def numeric(ev):
        got = _number(get(ev))
        return got is not None and compare(got, number)
    return numeric


def compile_node(node, where, depth=0):
    if depth > 8:
        raise RuleError(f"{where}: conditions nested too deeply")
    if not isinstance(node, dict):
        raise RuleError(f"{where}: expected an object")
    if "all" in node or "any" in node:
        key = "all" if "all" in node else "any"
        children = node[key]
        if not isinstance(children, list) or not children:
            raise RuleError(f"{where}: '{key}' needs a non-empty list")
        funcs = [compile_node(child, where, depth + 1) for child in children]
        return (lambda ev: all(f(ev) for f in funcs)) if key == "all" else (lambda ev: any(f(ev) for f in funcs))
    if "not" in node:
        inner = compile_node(node["not"], where, depth + 1)
        return lambda ev: not inner(ev)
    return make_condition(node, where)


def _check_window(spec, where, need_count=True):
    if not isinstance(spec, dict):
        raise RuleError(f"{where}: expected an object")
    if need_count and not (isinstance(spec.get("count"), int) and spec["count"] >= 1):
        raise RuleError(f"{where}: 'count' must be an integer >= 1")
    if not (isinstance(spec.get("window_s"), int) and spec["window_s"] > 0):
        raise RuleError(f"{where}: 'window_s' must be a positive integer")
    group = spec.get("group_by", [])
    if not isinstance(group, list):
        raise RuleError(f"{where}: 'group_by' must be a list")


def compile_rule(rule):
    where = f"rule {rule.get('id', '?')}"
    for key in ("id", "title", "severity", "attack"):
        if key not in rule:
            raise RuleError(f"{where}: missing '{key}'")
    if rule["severity"] not in SEV_RANK:
        raise RuleError(f"{where}: severity must be one of {SEVERITIES}")
    attack = rule["attack"]
    if not isinstance(attack, dict) or not all(attack.get(k) for k in ("id", "name", "tactic")):
        raise RuleError(f"{where}: 'attack' needs id, name and tactic")
    if "logsource" in rule and not isinstance(rule["logsource"], list):
        raise RuleError(f"{where}: 'logsource' must be a list")
    if ("match" in rule) == ("sequence" in rule):
        raise RuleError(f"{where}: provide exactly one of 'match' or 'sequence'")
    compiled = dict(rule)
    if "sequence" in rule:
        seq = rule["sequence"]
        _check_window(seq, where + " sequence", need_count=False)
        for step in ("first", "then"):
            if not isinstance(seq.get(step), dict) or "match" not in seq[step]:
                raise RuleError(f"{where}: sequence needs '{step}' with a 'match'")
        compiled["_first"] = compile_node(seq["first"]["match"], where)
        compiled["_then"] = compile_node(seq["then"]["match"], where)
    else:
        compiled["_match"] = compile_node(rule["match"], where)
        if "threshold" in rule:
            _check_window(rule["threshold"], where + " threshold")
    return compiled


def load_rules(paths=None):
    """Load built-in rules plus any extra files/directories of rule JSON."""
    sources = [BUILTIN_DIR] + [Path(p) for p in (paths or [])]
    files = []
    for source in sources:
        if source.is_dir():
            files += sorted(source.glob("*.json"))
        elif source.is_file():
            files.append(source)
        else:
            raise RuleError(f"rules path not found: {source}")
    rules, seen = [], set()
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RuleError(f"{file.name}: invalid JSON ({exc})") from exc
        for raw in data["rules"] if isinstance(data, dict) else data:
            rule = compile_rule(raw)
            if rule["id"] in seen:
                raise RuleError(f"duplicate rule id {rule['id']} in {file.name}")
            seen.add(rule["id"])
            rule["_file"] = file.name
            rules.append(rule)
    return rules


def public_rule(rule):
    return {k: v for k, v in rule.items() if not k.startswith("_") and k != "tests"}


def rules_digest(rules):
    payload = json.dumps([public_rule(r) for r in rules], sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------- evaluation
class Collector:
    """Aggregates hits for one rule so huge logs do not create huge result lists."""

    def __init__(self):
        self.hits = 0
        self.events = 0
        self.first = None
        self.last = None
        self.minutes = Counter()
        self.entities = {"user": Counter(), "src_ip": Counter(), "host": Counter()}
        self.samples = []

    def add(self, ts, evidence):
        self.hits += 1
        self.events += len(evidence)
        if ts:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)
            self.minutes[int(ts // 60) * 60] += 1
        for event in evidence:
            for key, counter in self.entities.items():
                value = event.get(key)
                if value and (value in counter or len(counter) < 20000):
                    counter[value] += 1
        room = 8 - len(self.samples)
        if room > 0:
            self.samples.extend(evidence[: min(3, room)])


def _group_key(event, fields):
    values = []
    for field in fields:
        value = event.get(field) if field in TOP_FIELDS else event["fields"].get(field)
        values.append("" if value is None else str(value))
    return tuple(values)


def _run_plain(rule, events, col):
    match = rule["_match"]
    for event in events:
        if match(event):
            col.add(event["ts"], [event])


def _run_threshold(rule, events, col):
    spec, match = rule["threshold"], rule["_match"]
    count, window = spec["count"], spec["window_s"]
    group = [g.lower() for g in spec.get("group_by", [])]
    distinct = spec.get("distinct", "").lower()
    get_distinct = _getter(distinct) if distinct else None
    state = {}
    for event in events:
        if not match(event):
            continue
        key = _group_key(event, group)
        entry = state.get(key)
        if entry is None:
            entry = state[key] = (deque(), Counter())
        window_events, seen = entry
        ts = event["ts"] or 0
        value = str(get_distinct(event)) if get_distinct else None
        window_events.append((ts, event, value))
        if get_distinct:
            seen[value] += 1
        while window_events and ts - window_events[0][0] > window:
            _, _, old = window_events.popleft()
            if get_distinct:
                seen[old] -= 1
                if seen[old] <= 0:
                    del seen[old]
        metric = len(seen) if get_distinct else len(window_events)
        if metric >= count:
            col.add(ts, [item[1] for item in window_events])
            window_events.clear()
            seen.clear()


def _run_sequence(rule, events, col):
    spec = rule["sequence"]
    window, need = spec["window_s"], spec["first"].get("count", 1)
    group = [g.lower() for g in spec.get("group_by", [])]
    first, then = rule["_first"], rule["_then"]
    state = {}
    for event in events:
        is_first = first(event)
        if not is_first and not then(event):
            continue
        key = _group_key(event, group)
        queue = state.setdefault(key, deque())
        ts = event["ts"] or 0
        if is_first:
            queue.append((ts, event))
        while queue and ts - queue[0][0] > window:
            queue.popleft()
        if not is_first and len(queue) >= need:
            col.add(ts, [item[1] for item in list(queue)[-5:]] + [event])
            queue.clear()


def run_rule(rule, events):
    sources = rule.get("logsource")
    if sources:
        events = [e for e in events if e["source"] in sources]
    col = Collector()
    if "sequence" in rule:
        _run_sequence(rule, events, col)
    elif "threshold" in rule:
        _run_threshold(rule, events, col)
    else:
        _run_plain(rule, events, col)
    return col


def sample_view(event):
    from .parsers import iso
    return {"time": iso(event["ts"]), "source": event["source"], "user": event["user"],
            "src_ip": event["src_ip"], "host": event["host"], "action": event["action"],
            "outcome": event["outcome"], "message": event["message"][:300],
            "where": f"{event['file']}:{event['line']}" if event["file"] else ""}


def detect(events, rules):
    """Run every rule. ``events`` must be sorted by time. Returns findings (most severe first)."""
    from .parsers import iso
    findings = []
    for rule in rules:
        col = run_rule(rule, events)
        if not col.hits:
            continue
        findings.append({
            "rule_id": rule["id"], "title": rule["title"], "severity": rule["severity"],
            "attack": rule["attack"], "description": rule.get("description", ""),
            "remediation": rule.get("remediation", ""), "hits": col.hits, "events": col.events,
            "first_seen": iso(col.first), "last_seen": iso(col.last),
            "entities": {k: [[v, c] for v, c in counter.most_common(5)] for k, counter in col.entities.items()},
            "samples": [sample_view(e) for e in col.samples],
            "_minutes": col.minutes,
        })
    findings.sort(key=lambda f: (-SEV_RANK[f["severity"]], -f["hits"], f["rule_id"]))
    return findings


def attack_matrix(rules, findings):
    fired = {}
    for finding in findings:
        fired[finding["rule_id"]] = finding["hits"]
    techniques = {}
    for rule in rules:
        a = rule["attack"]
        item = techniques.setdefault(a["id"], {"id": a["id"], "name": a["name"], "tactic": a["tactic"],
                                                "rules": [], "hits": 0, "status": "covered"})
        item["rules"].append(rule["id"])
        if rule["id"] in fired:
            item["hits"] += fired[rule["id"]]
            item["status"] = "detected"
    return sorted(techniques.values(), key=lambda t: (t["tactic"], t["id"]))
