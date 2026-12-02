# Adding your own detection rules

Put one or more JSON files in a folder and start Falcon with `--rules that-folder`
(works for `serve`, `analyze`, `validate-rules`). A file is a list of rules.

## Plain rule (fires on every matching event)
```json
{"id": "ORG-001", "title": "Finance server SSH login", "severity": "medium",
 "attack": {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"},
 "logsource": ["auth"],
 "description": "Anyone logging in to the finance server.",
 "remediation": "Confirm the login was expected.",
 "match": {"all": [{"field": "host", "op": "eq", "value": "fin-db01"},
                   {"field": "action", "op": "eq", "value": "ssh_login"},
                   {"field": "outcome", "op": "eq", "value": "success"}]}}
```

## Threshold rule: add `threshold` next to `match`
`{"count": 10, "window_s": 300, "group_by": ["src_ip"], "distinct": "user"}`
(`distinct` is optional: counts different values instead of events.)

## Sequence rule: use `sequence` instead of `match`
```json
"sequence": {"group_by": ["src_ip"], "window_s": 600,
  "first": {"count": 5, "match": {"field": "outcome", "op": "eq", "value": "failure"}},
  "then":  {"match": {"field": "outcome", "op": "eq", "value": "success"}}}
```

## Fields
Top-level: `source host user src_ip action outcome message file`.
Everything else is in the event's flattened, lower-cased `fields`
(for example `eventname`, `requestparameters.bucketname`, `eventid`, `commandline`,
`path_decoded`, `status`, `user_agent`, `command`, `group`).
Field names are case-insensitive. `logsource` values: `auth syslog web cloudtrail windows generic`.

Operators: `eq ne in not_in contains icontains contains_any icontains_any startswith endswith regex exists gt ge lt le`.
Combine with `all`, `any`, `not`.

## Self-tests (strongly recommended)
Add `"tests": {"format": "auth", "positive": [...], "negative": [...]}`; see `falcon_soc/validate.py`
for the sample format. Then run `python falcon.py validate-rules --rules your-folder`.
