"""Local web dashboard server (standard library). Binds to 127.0.0.1 by default.

Protections: random per-start access token required for all data endpoints, Host-header
allow-list (blocks DNS-rebinding), strict CSP, upload size cap, one analysis at a time.
"""
import hmac
import json
import re
import secrets
import shutil
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from . import __version__
from .analysis import analyze, list_runs, load_run, run_dir_for
from .rules import public_rule
from .validate import validate_rules

WEB = Path(__file__).resolve().parent / "web"
MAX_UPLOAD = 200 * 1024 * 1024
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}
PAGE_CSP = ("default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
DOWNLOADS = {"report.html": "text/html; charset=utf-8", "report.json": "application/json",
             "alerts.csv": "text/csv; charset=utf-8", "audit.jsonl": "application/x-ndjson"}


def parse_field_map(text):
    result = {}
    for part in re.split(r"[,\n]", text or ""):
        if "=" in part:
            key, value = part.split("=", 1)
            if key.strip() in ("ts", "host", "user", "src_ip", "action", "message", "outcome") and value.strip():
                result[key.strip()] = value.strip()
    return result


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, data_dir, rules, token, allowed_hosts, session_factory=None, verbose=False):
        super().__init__(address, Handler)
        self.data_dir, self.rules, self.token = Path(data_dir), rules, token
        self.allowed_hosts, self.verbose = set(allowed_hosts), verbose
        self.session_factory = session_factory
        self.lock = threading.Lock()
        (self.data_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "runs").mkdir(parents=True, exist_ok=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "FalconSOC/" + __version__

    def log_message(self, fmt, *args):
        if self.server.verbose:
            super().log_message(fmt, *args)

    # ---- helpers
    def send_bytes(self, status, body, ctype, csp=PAGE_CSP, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, payload):
        self.send_bytes(status, json.dumps(payload, default=str).encode("utf-8"), "application/json")

    def fail(self, status, message):
        self.send_json(status, {"error": message})

    def host_ok(self):
        return (self.headers.get("Host", "") or "").lower() in self.server.allowed_hosts

    def authorized(self, query):
        supplied = self.headers.get("X-Falcon-Token") or (query.get("token") or [""])[0]
        return hmac.compare_digest(supplied.encode(), self.server.token.encode())

    def route(self, method):
        if not self.host_ok():
            return self.fail(403, "host not allowed")
        url = urlparse(self.path)
        query, path = parse_qs(url.query), url.path
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            return self.send_bytes(200, (WEB / name).read_bytes(), ctype)
        if not (path.startswith("/api/")):
            return self.fail(404, "not found")
        if not self.authorized(query):
            return self.fail(401, "missing or wrong access token (use the URL printed in the terminal)")
        try:
            return self.api(method, path, query)
        except FileNotFoundError:
            return self.fail(404, "run not found")
        except ValueError as exc:
            return self.fail(400, str(exc))
        except Exception as exc:  # noqa: BLE001
            return self.fail(500, f"{type(exc).__name__}: {exc}")

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_DELETE(self):
        self.route("DELETE")

    # ---- API
    def api(self, method, path, query):
        srv = self.server
        parts = path.strip("/").split("/")  # api, ...
        if method == "GET" and path == "/api/status":
            try:
                import boto3  # noqa: F401
                has_boto = True
            except ImportError:
                has_boto = False
            return self.send_json(200, {"version": __version__, "rules": len(srv.rules), "boto3": has_boto})
        if method == "GET" and path == "/api/runs":
            return self.send_json(200, list_runs(srv.data_dir))
        if method == "GET" and path == "/api/rules":
            return self.send_json(200, [{**public_rule(r), "has_tests": bool(r.get("tests"))} for r in srv.rules])
        if method == "POST" and path == "/api/validate":
            return self.send_json(200, validate_rules(srv.rules))
        if method == "POST" and path == "/api/upload":
            return self.upload(query)
        if method == "POST" and path == "/api/analyze":
            return self.analyze_request()
        if len(parts) >= 3 and parts[1] == "runs":
            run_dir = run_dir_for(srv.data_dir, parts[2])
            if method == "GET" and len(parts) == 3:
                return self.send_json(200, load_run(srv.data_dir, parts[2]))
            if method == "DELETE" and len(parts) == 3:
                shutil.rmtree(run_dir)
                return self.send_json(200, {"deleted": parts[2]})
            if method == "GET" and len(parts) == 4 and parts[3] in DOWNLOADS:
                body = (run_dir / parts[3]).read_bytes()
                if parts[3] == "report.html":
                    return self.send_bytes(200, body, DOWNLOADS[parts[3]], csp=REPORT_CSP)
                return self.send_bytes(200, body, DOWNLOADS[parts[3]],
                                       extra={"Content-Disposition": f'attachment; filename="{parts[2][:8]}-{parts[3]}"'})
        return self.fail(404, "unknown endpoint")

    def upload(self, query):
        batch = (query.get("batch") or [""])[0]
        if not re.fullmatch(r"[0-9a-f]{8,32}", batch):
            raise ValueError("invalid batch id")
        name = re.sub(r"[^\w.\- ]", "_", Path((query.get("name") or ["upload"])[0]).name)[:120] or "upload"
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_UPLOAD:
            self.close_connection = True  # body not read; do not reuse this connection
            raise ValueError(f"upload must be 1 byte to {MAX_UPLOAD // (1024 * 1024)} MB")
        folder = self.server.data_dir / "uploads" / batch
        folder.mkdir(parents=True, exist_ok=True)
        remaining = length
        with open(folder / name, "wb") as handle:
            while remaining:
                chunk = self.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    break
                handle.write(chunk)
                remaining -= len(chunk)
        self.send_json(200, {"saved": name, "bytes": length - remaining})

    def analyze_request(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1 << 20:
            raise ValueError("request too large")
        body = json.loads(self.rfile.read(length) or b"{}")
        batch = str(body.get("batch", ""))
        aws_cfg = body.get("aws") if isinstance(body.get("aws"), dict) else None
        files = []
        folder = self.server.data_dir / "uploads" / batch
        if re.fullmatch(r"[0-9a-f]{8,32}", batch) and folder.is_dir():
            files = sorted(p for p in folder.iterdir() if p.is_file())
        if not files and not aws_cfg:
            raise ValueError("choose at least one log file, or enable the AWS scan")
        year = body.get("year")
        year = int(year) if str(year or "").isdigit() else None
        session, regions = None, None
        if aws_cfg:
            profile = str(aws_cfg.get("profile") or "")
            if profile and not re.fullmatch(r"[\w.\-@]+", profile):
                raise ValueError("invalid AWS profile name")
            regions = [r for r in re.split(r"[,\s]+", str(aws_cfg.get("regions") or "")) if re.fullmatch(r"[a-z]{2}-[a-z]+-\d", r)] or None
            factory = self.server.session_factory
            if factory is None:
                from .posture_aws import make_session as factory
            session = factory(profile or None)
        if not self.server.lock.acquire(blocking=False):
            return self.fail(409, "another analysis is running; try again in a moment")
        try:
            report = analyze(self.server.data_dir, files, rules=self.server.rules, year=year,
                             field_map=parse_field_map(body.get("field_map", "")), aws_session=session,
                             aws_regions=regions, name=str(body.get("name") or "")[:80])
        finally:
            self.server.lock.release()
            if folder.is_dir():
                shutil.rmtree(folder, ignore_errors=True)
        self.send_json(200, {"run_id": report["run_id"], "summary": report["summary"], "warnings": report["warnings"]})


def make_server(data_dir, rules, host="127.0.0.1", port=8000, token=None, extra_hosts=(), session_factory=None,
                verbose=False):
    token = token or secrets.token_urlsafe(24)
    allowed = {f"localhost:{port}", f"127.0.0.1:{port}", f"[::1]:{port}"}
    if host not in ("0.0.0.0", "::", ""):
        allowed.add(f"{host}:{port}".lower())
    allowed |= {h.lower() for h in extra_hosts}
    server = Server((host, port), data_dir, rules, token, allowed, session_factory, verbose)
    if port == 0:  # ephemeral port (tests): allow the real one
        real = server.server_address[1]
        server.allowed_hosts |= {f"localhost:{real}", f"127.0.0.1:{real}"}
    return server


def local_ips():
    """This machine's own IPv4 addresses (used to print a URL you can open from a VMware host)."""
    import socket
    found = set()
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("10.255.255.255", 1))  # no packet is sent; selects the outgoing interface
        found.add(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    try:
        found.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return sorted(ip for ip in found if not ip.startswith("127."))


def serve(data_dir, rules, host="127.0.0.1", port=8000, open_browser=True, extra_hosts=(), verbose=False):
    try:
        server = make_server(data_dir, rules, host, port, extra_hosts=extra_hosts, verbose=verbose)
    except OSError as exc:
        print(f"Could not start the dashboard on {host}:{port} ({exc.strerror or exc}).\n"
              f"Another program may be using that port. Try:  python falcon.py serve --port {port + 1}")
        return 2
    real = server.server_address[1]
    print(f"Falcon SOC dashboard (open this on THIS computer): http://localhost:{real}/?token={server.token}")
    if host in ("0.0.0.0", "::", ""):
        ips = local_ips()
        server.allowed_hosts |= {f"{ip}:{real}" for ip in ips}
        for ip in ips:
            print(f"From another computer on the same network (e.g. your VMware host): "
                  f"http://{ip}:{real}/?token={server.token}")
        print("WARNING: the dashboard is reachable from the network. Anyone who has the token can read your data. "
              "Use it only on a private/host-only network and stop it when done.")
    elif host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: listening beyond this computer. Use only on a trusted network.")
    print("Press Ctrl+C to stop.", flush=True)
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(f"http://localhost:{real}/?token={server.token}")).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
