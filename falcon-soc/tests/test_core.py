import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from falcon_soc.analysis import analyze, list_runs, load_run, verify_run
from falcon_soc.audit import verify_chain
from falcon_soc.parsers import parse_lines, parse_path, parse_ts
from falcon_soc.posture_aws import scan_aws
from falcon_soc.posture_host import scan_sshd
from falcon_soc.report import alerts_csv
from falcon_soc.rules import RuleError, compile_rule, detect, load_rules
from falcon_soc.validate import validate_rules

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class ParserTests(unittest.TestCase):
    def test_timestamps(self):
        self.assertEqual(parse_ts("2026-11-20T10:00:00Z"), parse_ts("2026-11-20 10:00:00"))
        self.assertEqual(parse_ts(1700000000000), 1700000000.0)
        self.assertEqual(parse_ts("/Date(1700000000000)/"), 1700000000.0)
        self.assertEqual(parse_ts("20/Nov/2026:10:00:00 +0000"), parse_ts("2026-11-20T10:00:00Z"))
        self.assertIsNone(parse_ts("not a time"))

    def test_syslog_ssh_and_sudo(self):
        lines = ["Nov 20 10:00:01 h sshd[1]: Failed password for invalid user bob from 203.0.113.5 port 22 ssh2",
                 "Nov 20 10:00:02 h sshd[1]: Accepted publickey for alice from 198.51.100.1 port 22 ssh2",
                 "Nov 20 10:00:03 h sudo:   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash",
                 "garbage line"]
        events, stats = parse_lines(lines, "syslog", year=2026)
        events = list(events)
        self.assertEqual([e["action"] for e in events], ["ssh_login", "ssh_login", "sudo"])
        self.assertEqual((events[0]["user"], events[0]["src_ip"], events[0]["outcome"]), ("bob", "203.0.113.5", "failure"))
        self.assertEqual(events[2]["fields"]["command"], "/bin/bash")
        self.assertEqual(stats["errors"], 1)

    def test_web_decodes_paths(self):
        line = '1.2.3.4 - - [20/Nov/2026:10:00:00 +0000] "GET /a?x=%2e%2e%2f%2e%2e%2fetc/passwd HTTP/1.1" 404 10 "-" "curl"'
        event = list(parse_lines([line], "web")[0])[0]
        self.assertIn("../../etc/passwd", event["fields"]["path_decoded"])
        self.assertEqual(event["outcome"], "failure")

    def test_cloudtrail_gz_json_array_and_field_map(self):
        rec = {"eventTime": "2026-11-20T10:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets",
               "userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "1.2.3.4", "errorCode": "AccessDenied"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trail.json.gz"
            with gzip.open(path, "wt") as fh:
                json.dump({"Records": [rec]}, fh)
            events, info = parse_path(path)
            self.assertEqual(info["parsed"], 1)
            self.assertEqual((events[0]["source"], events[0]["outcome"], events[0]["user"]), ("cloudtrail", "failure", "bob"))
            custom = Path(tmp) / "custom.jsonl"
            custom.write_text(json.dumps({"when": "2026-11-20T10:00:00Z", "actor": {"name": "zed"}, "client": {"ip": "9.9.9.9"}}) + "\n")
            events, _ = parse_path(custom, field_map={"ts": "when", "user": "actor.name", "src_ip": "client.ip"})
            self.assertEqual((events[0]["user"], events[0]["src_ip"]), ("zed", "9.9.9.9"))
            self.assertIsNotNone(events[0]["ts"])

    def test_event_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.log"
            path.write_text("\n".join(f"Nov 20 10:00:{i:02d} h sshd[1]: Failed password for x from 1.1.1.1 port 1 ssh2" for i in range(30)))
            events, info = parse_path(path, year=2026, limit=10)
            self.assertEqual((len(events), info["truncated"]), (10, True))


class RuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()

    def test_all_builtin_rules_have_tests_and_pass(self):
        results = validate_rules(self.rules)
        self.assertGreaterEqual(len(results), 40)
        self.assertEqual([r for r in results if r["status"] != "pass"], [])

    def test_mapping_complete(self):
        for rule in self.rules:
            self.assertRegex(rule["attack"]["id"], r"^T\d{4}(\.\d{3})?$")

    def test_invalid_rules_rejected(self):
        base = {"id": "X", "title": "t", "severity": "high", "attack": {"id": "T1", "name": "n", "tactic": "t"}}
        for bad in ({**base, "severity": "urgent"}, {**base}, {**base, "match": {"field": "a", "op": "nope", "value": 1}},
                    {**base, "match": {"field": "a", "op": "regex", "value": "("}},
                    {**base, "match": {"field": "a", "op": "eq", "value": 1}, "threshold": {"count": 0, "window_s": 5}}):
            with self.assertRaises(RuleError):
                compile_rule(bad)

    def test_threshold_window_semantics(self):
        rule = compile_rule({"id": "T", "title": "t", "severity": "low", "attack": {"id": "T1", "name": "n", "tactic": "t"},
                             "match": {"field": "action", "op": "eq", "value": "x"},
                             "threshold": {"count": 3, "window_s": 10, "group_by": ["src_ip"]}})
        def ev(ts, ip): return {"source": "s", "ts": ts, "host": "", "user": "", "src_ip": ip, "action": "x",
                                "outcome": "", "message": "", "fields": {}, "file": "", "line": 0}
        slow = [ev(t, "1.1.1.1") for t in (0, 20, 40, 60)]
        self.assertEqual(detect(slow, [rule]), [])
        mixed = [ev(0, "1.1.1.1"), ev(1, "2.2.2.2"), ev(2, "1.1.1.1"), ev(3, "2.2.2.2")]
        self.assertEqual(detect(mixed, [rule]), [])
        fast = [ev(t, "1.1.1.1") for t in (0, 1, 2)]
        self.assertEqual(detect(fast, [rule])[0]["hits"], 1)

    def test_custom_rule_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mine.json"
            path.write_text(json.dumps([{"id": "ORG-1", "title": "Finance login", "severity": "medium",
                "attack": {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"},
                "logsource": ["auth"], "match": {"field": "user", "op": "eq", "value": "cfo"}}]))
            rules = load_rules([path])
            events = sorted(parse_lines(["Nov 20 10:00:00 h sshd[1]: Accepted password for cfo from 1.2.3.4 port 5 ssh2"], "syslog", year=2026)[0],
                            key=lambda e: e["ts"])
            self.assertIn("ORG-1", [f["rule_id"] for f in detect(events, rules)])


class FakeAWS:
    """Minimal stand-in for boto3 returning risky configurations."""
    class Err(Exception):
        def __init__(self, code):
            self.response = {"Error": {"Code": code}}

    def client(self, name, region_name=None):
        Err, outer = self.Err, self
        class C:
            def can_paginate(self, op): return False
            def get_caller_identity(self): return {"Account": "111122223333"}
            def list_buckets(self): return {"Buckets": [{"Name": "open-bucket"}, {"Name": "private-bucket"}]}
            def get_public_access_block(self, Bucket):
                if Bucket == "open-bucket": raise Err("NoSuchPublicAccessBlockConfiguration")
                return {"PublicAccessBlockConfiguration": dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)}
            def get_bucket_policy_status(self, Bucket):
                if Bucket == "open-bucket": return {"PolicyStatus": {"IsPublic": True}}
                raise Err("NoSuchBucketPolicy")
            def get_bucket_acl(self, Bucket): return {"Grants": []}
            def get_bucket_tagging(self, Bucket):
                if Bucket == "open-bucket": return {"TagSet": [{"Key": "Owner", "Value": "data-team"}]}
                raise Err("NoSuchTagSet")
            def get_account_summary(self): return {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}}
            def generate_credential_report(self): return {"State": "COMPLETE"}
            def get_credential_report(self):
                return {"Content": b"user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active\n"
                                   b"<root_account>,not_supported,false,false,N/A,false\nbob,true,false,true,2020-01-01T00:00:00+00:00,false\n"}
            def list_policies(self, **kw): return {"Policies": [{"Arn": "arn:x", "PolicyName": "Everything", "DefaultVersionId": "v1"}]}
            def get_policy_version(self, **kw): return {"PolicyVersion": {"Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}}
            def list_entities_for_policy(self, **kw): return {"PolicyUsers": [{"UserName": "bob"}]}
            def get_account_password_policy(self): raise Err("NoSuchEntity")
            def describe_trails(self, **kw): return {"trailList": []}
            def describe_regions(self): return {"Regions": [{"RegionName": "us-east-1"}]}
            def describe_security_groups(self):
                return {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web", "Tags": [{"Key": "team", "Value": "platform"}],
                        "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
                                          {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]}]}
            def describe_db_instances(self):
                return {"DBInstances": [{"DBInstanceIdentifier": "db1", "PubliclyAccessible": True, "StorageEncrypted": False, "TagList": []}]}
            def list_detectors(self): return {"DetectorIds": []}
        return C()


class PostureTests(unittest.TestCase):
    def test_aws_findings_owner_and_skipped(self):
        result = scan_aws(FakeAWS(), sleep=lambda _s: None)
        titles = {f["title"] for f in result["findings"]}
        for expected in ("S3 bucket is publicly accessible", "Root account has no MFA", "IAM user with console password has no MFA",
                         "IAM access key older than 90 days", "Attached customer-managed policy grants full admin",
                         "No IAM account password policy", "No CloudTrail trail configured",
                         "SSH (port 22) open to the internet", "RDS instance is publicly accessible", "GuardDuty is not enabled"):
            self.assertIn(expected, titles)
        self.assertNotIn("HTTPS", " ".join(titles))  # port 443 alone is not flagged
        owners = {f["resource"]: f["owner"] for f in result["findings"]}
        self.assertEqual(owners["open-bucket"], "data-team")
        self.assertEqual(owners["sg-1 (web)"], "platform")
        self.assertEqual(result["account"], "111122223333")

    def test_denied_checks_are_reported_not_hidden(self):
        class Denied:
            def client(self, *a, **k):
                class C:
                    def __getattr__(self, n):
                        def f(*a, **k): raise FakeAWS.Err("AccessDenied")
                        return f
                return C()
        result = scan_aws(Denied(), regions=["us-east-1"], sleep=lambda _s: None)
        self.assertEqual(result["findings"], [])
        self.assertTrue(any(s["reason"] == "AccessDenied" for s in result["skipped"]))

    def test_sshd_config(self):
        findings = scan_sshd(SAMPLES / "sshd_config")
        titles = {f["title"] for f in findings}
        self.assertTrue({"SSH root login allowed", "SSH password authentication enabled", "SSH logging level too low"} <= titles)


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.rules = load_rules()

    def run_samples(self):
        return analyze(self.data, sorted(SAMPLES.iterdir()), rules=self.rules, year=2026, name="t")

    def test_samples_detect_planted_issues_and_audit_verifies(self):
        report = self.run_samples()
        fired = {d["rule_id"] for d in report["detections"]}
        for rid in ("FAL-LNX-001", "FAL-LNX-003", "FAL-AWS-004", "FAL-WIN-009", "FAL-WEB-007", "FAL-WIN-010"):
            self.assertIn(rid, fired)
        self.assertEqual(report["summary"]["parse_errors"], 0)
        run_dir = self.data / "runs" / report["run_id"]
        self.assertTrue(verify_run(run_dir)["ok"])
        self.assertEqual(load_run(self.data, report["run_id"])["integrity"]["ok"], True)
        self.assertEqual(len(list_runs(self.data)), 1)

    def test_tampering_detected(self):
        report = self.run_samples()
        run_dir = self.data / "runs" / report["run_id"]
        lines = (run_dir / "audit.jsonl").read_text().splitlines()
        row = json.loads(lines[1]); row["details"]["parsed"] = 999999
        (run_dir / "audit.jsonl").write_text("\n".join([lines[0], json.dumps(row), *lines[2:]]) + "\n")
        self.assertFalse(verify_chain(run_dir / "audit.jsonl")[0])
        report2 = self.run_samples()
        rp = self.data / "runs" / report2["run_id"] / "report.json"
        rp.write_text(rp.read_text().replace('"complete"', '"edited"'))
        self.assertFalse(verify_run(rp.parent)["ok"])

    def test_hmac_key(self):
        import os
        os.environ["FALCON_AUDIT_KEY"] = "secret"
        try:
            report = self.run_samples()
            path = self.data / "runs" / report["run_id"] / "audit.jsonl"
            self.assertTrue(verify_run(path.parent)["ok"])
            os.environ["FALCON_AUDIT_KEY"] = "wrong"
            self.assertFalse(verify_run(path.parent)["ok"])
        finally:
            os.environ.pop("FALCON_AUDIT_KEY", None)

    def test_malicious_log_content_is_escaped_and_csv_safe(self):
        evil = self.data / "evil.log"
        evil.write_text("\n".join(
            f'Nov 20 10:00:{i:02d} h sshd[1]: Failed password for <script>alert(1)</script> from 203.0.113.5 port 1 ssh2'
            for i in range(10)))
        report = analyze(self.data, [evil], rules=self.rules, year=2026)
        html = (self.data / "runs" / report["run_id"] / "report.html").read_text()
        self.assertNotIn("<script>alert(1)</script>", html)
        report["detections"][0]["title"] = "=HYPERLINK(\"http://x\")"
        self.assertIn("'=HYPERLINK", alerts_csv(report))

    def test_unparseable_file_warns(self):
        junk = self.data / "junk.log"
        junk.write_text("nothing useful here\nat all\n")
        report = analyze(self.data, [junk], rules=self.rules)
        self.assertTrue(any("no lines could be parsed" in w for w in report["warnings"]))


if __name__ == "__main__":
    unittest.main()
