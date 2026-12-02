import json
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from falcon_soc.analysis import analyze
from falcon_soc.parsers import parse_path, sniff_format
from falcon_soc.posture_aws import scan_aws
from falcon_soc.rules import load_rules
from falcon_soc.server import make_server, serve

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class FormatSniffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_json_array_without_json_extension(self):
        path = self.dir / "events.log"
        path.write_text(json.dumps([{"timestamp": "2026-11-20T10:00:00Z", "user": "alice", "action": "login"}]))
        events, info = parse_path(path)
        self.assertEqual((info["format"], len(events)), ("jsonfile", 1))

    def test_csv_without_csv_extension(self):
        path = self.dir / "win_export.txt"
        path.write_text("TimeCreated,EventId,UserName,Message\n2026-11-20T10:00:00Z,4624,bob,ok\n")
        events, info = parse_path(path)
        self.assertEqual((info["format"], len(events)), ("csv", 1))

    def test_syslog_and_web_are_not_mistaken_for_csv(self):
        self.assertEqual(sniff_format(SAMPLES / "auth.log"), "syslog")
        self.assertEqual(sniff_format(SAMPLES / "access.log"), "web")


class WindowsExportTests(unittest.TestCase):
    MESSAGE = ("An account failed to log on.\r\n\tAccount Name:\t\tWS01$\r\n\tAccount Name:\t\tadministrator\r\n"
               "\tSource Network Address:\t203.0.113.9")

    def write(self, directory, encoding):
        import csv
        path = Path(directory) / f"sec-{encoding}.csv"
        with open(path, "w", newline="", encoding=encoding) as handle:
            writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
            writer.writerow(["TimeCreated", "EventId", "MachineName", "Message"])
            for i in range(12):
                writer.writerow([f"11/20/2026 10:00:{i:02d} AM", 4625, "WS01", self.MESSAGE])
        return path

    def test_bom_and_utf16_exports_parse_fully(self):
        with tempfile.TemporaryDirectory() as tmp:
            for encoding in ("utf-8-sig", "utf-16"):
                events, info = parse_path(self.write(tmp, encoding))
                self.assertEqual((info["parsed"], info["errors"]), (12, 0), encoding)
                self.assertIsNotNone(events[0]["ts"], encoding)
                self.assertEqual((events[0]["src_ip"], events[0]["user"]), ("203.0.113.9", "administrator"), encoding)

    def test_burst_detected_from_message_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = analyze(tmp, [self.write(tmp, "utf-8-sig")], rules=load_rules())
            hit = {d["rule_id"]: d for d in report["detections"]}["FAL-WIN-001"]
            self.assertEqual(hit["entities"]["src_ip"][0][0], "203.0.113.9")


class RobustnessTests(unittest.TestCase):
    def test_odd_aws_data_does_not_drop_checks(self):
        class Err(Exception):
            def __init__(self, code):
                self.response = {"Error": {"Code": code}}

        class C:
            def can_paginate(self, op): return False
            def get_caller_identity(self): return {"Account": "1"}
            def list_buckets(self): return {"Buckets": [{"Name": "b1"}]}
            def get_public_access_block(self, Bucket): raise Err("NoSuchPublicAccessBlockConfiguration")
            def get_bucket_policy_status(self, Bucket): raise Err("NoSuchBucketPolicy")
            def get_bucket_acl(self, Bucket): return {"Grants": [{"Grantee": None}, "junk", {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]}
            def get_bucket_tagging(self, Bucket): raise Err("NoSuchTagSet")
            def get_account_summary(self): return {"SummaryMap": {"AccountMFAEnabled": 1}}
            def generate_credential_report(self): return {"State": "COMPLETE"}
            def get_credential_report(self): return {"Content": b"user,password_enabled,mfa_active\n"}
            def list_policies(self, **k): return {"Policies": [{"Arn": "a", "PolicyName": "P", "DefaultVersionId": "v1"}]}
            def get_policy_version(self, **k): return {"PolicyVersion": {"Document": {"Statement": [None, {"Effect": "Allow"}, {"Effect": "Allow", "Action": "*", "Resource": ["*"]}]}}}
            def list_entities_for_policy(self, **k): return {"PolicyUsers": []}
            def get_account_password_policy(self): return {"PasswordPolicy": {"MinimumPasswordLength": 14}}
            def describe_trails(self, **k): return {"trailList": [{"Name": "t", "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}]}
            def get_trail_status(self, **k): return {"IsLogging": True}
            def describe_security_groups(self): return {"SecurityGroups": []}
            def describe_db_instances(self): return {"DBInstances": []}
            def list_detectors(self): return {"DetectorIds": ["d"]}

        class S:
            def client(self, *a, **k): return C()

        result = scan_aws(S(), regions=["us-east-1"], sleep=lambda _s: None)
        titles = {f["title"] for f in result["findings"]}
        self.assertIn("S3 bucket is publicly accessible", titles)
        self.assertIn("Attached customer-managed policy grants full admin", titles)
        self.assertEqual(result["skipped"], [])

    def test_report_html_has_fix_first_and_attack_ratio(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = analyze(tmp, sorted(SAMPLES.iterdir()), rules=load_rules(), year=2026)
            html = (Path(tmp) / "runs" / report["run_id"] / "report.html").read_text(encoding="utf-8")
            self.assertIn("<h2>Fix first</h2>", html)
            self.assertIn("ATT&amp;CK techniques observed:", html)


class NetworkTests(unittest.TestCase):
    def test_port_in_use_returns_clean_error(self):
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                code = serve(tmp, load_rules(), "127.0.0.1", port, open_browser=False)
            self.assertEqual(code, 2)
        finally:
            blocker.close()

    def test_vm_host_access_requires_allow_host(self):
        """From the VMware host machine the Host header is the VM's IP, which must be allow-listed."""
        with tempfile.TemporaryDirectory() as tmp:
            server = make_server(tmp, load_rules(), host="127.0.0.1", port=0, token="tok",
                                 extra_hosts=["192.168.56.101:8000"])
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}/api/status"

                def get(host, token="tok"):
                    req = urllib.request.Request(base, headers={"Host": host, "X-Falcon-Token": token})
                    try:
                        return urllib.request.urlopen(req).status
                    except urllib.error.HTTPError as exc:
                        return exc.code
                self.assertEqual(get("192.168.56.101:8000"), 200)
                self.assertEqual(get("192.168.56.102:8000"), 403)
                self.assertEqual(get("192.168.56.101:8000", token="bad"), 401)
            finally:
                server.shutdown()
                server.server_close()

    def test_oversized_upload_rejected_without_reading_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = make_server(tmp, load_rules(), port=0, token="tok")
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                port = server.server_address[1]
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                s.sendall((f"POST /api/upload?batch={'ab' * 8}&name=x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                           "X-Falcon-Token: tok\r\nContent-Length: 999999999999\r\n\r\n").encode())
                reply = s.recv(4096).decode()
                s.close()
                self.assertIn("400", reply.splitlines()[0])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
