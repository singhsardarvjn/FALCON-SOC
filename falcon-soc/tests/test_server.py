import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from falcon_soc.rules import load_rules
from falcon_soc.server import make_server

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.server = make_server(cls.tmp.name, load_rules(), port=0, token="tok123")
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.tmp.cleanup()

    def call(self, path, method="GET", body=None, token="tok123", headers=None):
        req = urllib.request.Request(self.base + path, data=body, method=method)
        if token: req.add_header("X-Falcon-Token", token)
        for k, v in (headers or {}).items(): req.add_header(k, v)
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def test_static_page_and_csp(self):
        status, body, headers = self.call("/", token=None)
        self.assertEqual(status, 200)
        self.assertIn(b"Falcon", body)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])

    def test_token_required(self):
        self.assertEqual(self.call("/api/runs", token=None)[0], 401)
        self.assertEqual(self.call("/api/runs", token="nope")[0], 401)
        self.assertEqual(self.call("/api/runs")[0], 200)

    def test_foreign_host_header_rejected(self):
        status, _, _ = self.call("/api/runs", headers={"Host": "evil.example.com"})
        self.assertEqual(status, 403)

    def test_upload_analyze_download_delete(self):
        batch = "ab" * 8
        for f in (SAMPLES / "auth.log", SAMPLES / "cloudtrail.json"):
            status, _, _ = self.call(f"/api/upload?batch={batch}&name={f.name}", "POST", f.read_bytes())
            self.assertEqual(status, 200)
        status, body, _ = self.call("/api/analyze", "POST", json.dumps({"batch": batch, "year": "2026", "name": "x"}).encode())
        self.assertEqual(status, 200, body)
        run_id = json.loads(body)["run_id"]
        status, body, _ = self.call(f"/api/runs/{run_id}")
        self.assertTrue(json.loads(body)["integrity"]["ok"])
        status, body, headers = self.call(f"/api/runs/{run_id}/report.html")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.call(f"/api/runs/{run_id}/alerts.csv")[0], 200)
        self.assertEqual(self.call("/api/runs/..%2f..%2fetc")[0], 400)
        self.assertEqual(self.call(f"/api/runs/{run_id}", "DELETE")[0], 200)
        self.assertEqual(self.call(f"/api/runs/{run_id}")[0], 404)

    def test_bad_requests(self):
        self.assertEqual(self.call("/api/upload?batch=zz&name=a", "POST", b"x")[0], 400)
        self.assertEqual(self.call("/api/analyze", "POST", json.dumps({"batch": "ab" * 8}).encode())[0], 400)
        self.assertEqual(self.call("/api/validate", "POST", b"")[0], 200)

    def test_aws_scan_through_api_uses_injected_session(self):
        from test_core import FakeAWS
        self.server.session_factory = lambda profile: FakeAWS()
        try:
            status, body, _ = self.call("/api/analyze", "POST", json.dumps({"aws": {"regions": "us-east-1"}}).encode())
            self.assertEqual(status, 200, body)
            run_id = json.loads(body)["run_id"]
            report = json.loads(self.call(f"/api/runs/{run_id}")[1])
            self.assertGreater(report["summary"]["posture_findings"], 5)
        finally:
            self.server.session_factory = None


if __name__ == "__main__":
    unittest.main()
