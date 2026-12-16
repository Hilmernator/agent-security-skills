"""DAST scope, evidence projection and real synthetic HTTP behavior, on loopback and over TLS."""
import hashlib
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import base64
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

SCRIPT = Path(__file__).resolve().parents[1] / "skills/local-dast/scripts/dast.py"
spec = importlib.util.spec_from_file_location("local_dast", SCRIPT)
dast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dast)


def sibling(name):
    """Another script of the skill, loaded as a module."""
    found = importlib.util.spec_from_file_location("local_dast_" + name, SCRIPT.with_name(name + ".py"))
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


catcher, coverage, peek = sibling("catcher"), sibling("coverage"), sibling("peek")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.paths.append(self.path)
        status = 200
        user = self.headers.get("Authorization", "anonymous")
        body = {"id": user, "private": "synthetic-private-canary"}
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/forbidden-followup")
            self.end_headers()
            return
        if self.path == "/object" and self.server.fixed and user != "owner":
            status, body = 403, {"error": "denied"}
        data = json.dumps(body).encode()
        if self.path == "/large":
            data = b"x" * (dast.MAX_BODY + 1)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "session=synthetic-cookie-canary")
        self.end_headers()
        try:
            if self.path == "/slow":
                for byte in data:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                    time.sleep(0.03)
                return
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass


    def do_POST(self):
        self.server.writes.append((self.command, self.path))
        sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        user = (self.headers.get("Cookie") or "").removeprefix("session=") or "anonymous"
        if self.path == "/login":
            known = sent.get("password") == "synthetic-password-canary"
            self.send_response(303 if known else 401)
            if known:
                self.send_header("Set-Cookie", f"session={sent['user']}; HttpOnly; Path=/")
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        denied = self.server.fixed and user != "owner"
        title = sent.get("title", "") if isinstance(sent, dict) else ""
        data = json.dumps({"error": "denied"} if denied else {"changed_by": user, "title": title}).encode()
        self.send_response(403 if denied else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_PUT = do_PATCH = do_DELETE = do_POST


class Api(BaseHTTPRequestHandler):
    """A token API and an MCP endpoint behind an authorizer. Its flaws are on until server.fixed is set."""
    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="application/json", headers=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def user(self):
        return self.server.tokens.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

    def do_GET(self):
        user = self.user()
        if self.path == "/me" and user:
            return self.answer(200, {"status": "success", "data": {"username": user, "admin": user in self.server.admins}})
        self.answer(401 if self.path == "/me" else 404, {"status": "fail"})

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        self.server.writes.append((self.path, sent.get("method")))
        fixed, user = self.server.fixed, self.user()
        if self.path == "/login":
            if sent.get("password") != "synthetic-password-canary":
                return self.answer(401, {"status": "fail"})
            token = f"synthetic-token-canary-{sent['username']}"
            self.server.tokens[token] = sent["username"]
            return self.answer(200, {"status": "success", "data": {"auth_token": token}})
        if self.path == "/signin":  # the flaw: a failed sign-in tells whether the account exists
            return self.answer(401, {"status": "fail", "message": "No such user" if not fixed and sent.get("username") != "user" else "Wrong name or password"})
        if self.path == "/register":
            if sent.get("admin") and not fixed:  # the flaw: the caller chooses their own role
                self.server.admins.add(sent["username"])
            return self.answer(200, {"status": "success"})
        if self.path == "/mcp-open":  # an event stream the server never closes
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"event: message\ndata: {}\n\n")
            self.wfile.flush()
            time.sleep(0.5)
            return
        if self.path == "/mcp":
            if not user and (fixed or sent.get("method") != "tools/list"):  # the flaw: anyone may list the tools
                challenge = [("WWW-Authenticate", 'Bearer resource_metadata="https://gateway.test/.well-known/oauth-protected-resource"')]
                return self.answer(401, {"error": "unauthorized"}, headers=challenge if fixed else ())
            session = [("Mcp-Session-Id", f"synthetic-session-canary-{user}")]
            if getattr(self.server, "stateful", False) and sent.get("method") != "initialize" and self.headers.get("Mcp-Session-Id") != session[0][1]:
                return self.answer(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Missing session ID"}})
            result = {"jsonrpc": "2.0", "id": sent.get("id"), "result": {"tools": [{"name": "notes___read"}], "isError": False}}
            if sent.get("method") == "initialize":
                return self.answer(200, result, headers=session)
            return self.answer(200, f"event: ping\ndata: {{}}\n\nevent: message\ndata: {json.dumps(result)}\n\n".encode(), "text/event-stream")
        self.answer(404, {})


POLICY = """# Profile

## Access policy

Status: PROPOSED

| ID | Route | Resource | Action | anonymous | member | Enforced at |
| --- | --- | --- | --- | --- | --- | --- |
| P1 | GET /object | object | read | deny | allow if owner | no check found |
| P2 | PUT /object | object | update | deny | allow if owner | no check found |

## Data
"""
REMOTE_HOST = "staging.example.test"  # .test is reserved and never resolves; the tests send it to a local server
REMOTE = f"https://{REMOTE_HOST}"


class Flow(BaseHTTPRequestHandler):
    """A sign-in flow as browsers meet it: a form, a redirect that carries a code, a page that carries a hidden field, a link in JSON, an upload."""
    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="application/json", **headers):
        data = body.encode()
        self.send_response(status)
        for key, value in {"Content-Type": kind, "Content-Length": str(len(data)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.paths.append(self.path)
        self.server.heads.append(dict(self.headers))
        if self.path == "/token":
            self.answer(200, json.dumps({"access_token": "eyJ" + "a" * 700 + ".synthetic-jwt-canary.sig"}))
        elif self.path == "/state":
            self.answer(200, '{"version": 3}', **{"Set-Cookie": "sid=synthetic-sid-canary; Path=/; HttpOnly"})
        elif self.path == "/consent":
            self.answer(200, '<form><input type="hidden" name="csrf_token" value="synthetic-csrf-canary"></form>', "text/html")
        elif self.path == "/authorize":
            self.answer(302, "", Location="http://127.0.0.1/callback/synthetic-seg-canary?code=synthetic-code-canary&state=..%2Fadmin")
        else:
            self.answer(200, json.dumps({"url": "http://127.0.0.1/s/synthetic-link-canary?p=view&sig=synthetic-sig-canary"}))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.writes.append((self.path, self.headers.get("Content-Type"), body))
        self.server.heads.append(dict(self.headers))
        self.answer(200, "{}")


class Reflecting(BaseHTTPRequestHandler):
    """A page that puts its query into HTML: unescaped at /search, escaped at /quiet."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        self.server.paths.append(url.path)
        self.server.heads.append(self.headers.get("Cookie"))
        said = (parse_qs(url.query).get("q") or [""])[0]
        body = ("<html><body><p>Results for %s</p></body></html>" % (said if url.path == "/search" else escape(said))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if url.path == "/login":
            self.send_header("Set-Cookie", "sid=synthetic-session; Path=/")
        self.end_headers()
        self.wfile.write(body)


class Leaky(BaseHTTPRequestHandler):
    """A tag API that returns its creator's whole user record, stored password hash included, beside a masked key and a sign-in token."""
    HASH = "scrypt:32768:8:1$synthetic0salt00$" + "ab" * 64

    def log_message(self, *args):
        pass

    def do_GET(self):
        record = {"id": 5, "name": "finance", "access_token": "synthetic-token-canary", "api_key": "********",
                  "created_by": {"username": "alice", "password": self.HASH, "email": "alice@example.test"}}
        body = json.dumps({"result": [record] if self.path == "/tags" else {"id": 5}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class DastTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"DAST_PEER_AUTH": "peer", "DAST_OWNER_AUTH": "owner"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def plan(self, target="http://127.0.0.1:48173"):
        return {"target": target, "cases": [{"id": "health", "path": "/", "expect_status": [200]}]}

    def server(self, handler=Handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.fixed, server.paths, server.writes, server.heads = False, [], [], []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        return server, f"http://127.0.0.1:{server.server_port}"

    def tls_server(self):
        """The same server behind a throw-away certificate. Requests for REMOTE_HOST:443 are sent to it; nothing leaves this machine."""
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("No openssl binary to make a throw-away certificate")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(folder))
        cert, key = folder / "cert.pem", folder / "key.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key), "-out", str(cert),
                        "-subj", f"/CN={REMOTE_HOST}", "-addext", f"subjectAltName=DNS:{REMOTE_HOST}"], check=True, capture_output=True)
        server, _ = self.server()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        connect = socket.create_connection

        def local_only(address, *args, **kwargs):
            self.assertEqual(address, (REMOTE_HOST, 443))
            return connect(("127.0.0.1", server.server_port), *args, **kwargs)

        redirect = patch.object(socket, "create_connection", local_only)
        redirect.start()
        self.addCleanup(redirect.stop)
        return server, str(cert)

    def test_a_remote_target_is_one_https_hostname_named_on_the_command_line(self):
        self.assertEqual(dast.validate_plan(self.plan(REMOTE), remote=REMOTE), (REMOTE_HOST, 443))
        with self.assertRaises(ValueError):
            dast.validate_plan(self.plan(REMOTE))
        with self.assertRaises(ValueError):
            dast.validate_plan(self.plan(REMOTE), remote="https://other.example.test")
        with self.assertRaises(ValueError):
            dast.validate_plan(self.plan(), remote=REMOTE)
        for origin in ["http://staging.example.test", "https://10.0.0.7", "https://127.0.0.1", "https://localhost", "https://staging.example.test:8443",
                       "https://staging.example.test/", "https://user@staging.example.test", "https://Staging.example.test", "https://staging.example.test.",
                       "https://-staging.example.test", "https://staging.example.123", "https://[::1]", "https://staging.example.test\n", ""]:
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                dast.validate_plan(self.plan(origin), remote=origin)
        path = Path(tempfile.mkdtemp()) / "plan.json"
        self.addCleanup(lambda: shutil.rmtree(path.parent))
        path.write_text(json.dumps(self.plan(REMOTE)))
        result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--http-only"], capture_output=True, text=True)
        self.assertEqual((result.returncode, json.loads(result.stdout)["status"]), (2, "incomplete"))
        self.assertNotIn(REMOTE_HOST, result.stdout + result.stderr)

    def test_a_remote_run_verifies_the_certificate_and_says_what_it_is(self):
        import ssl
        if ssl.OPENSSL_VERSION.startswith("LibreSSL 2."):
            # macOS's own Python 3.9 cannot verify a certificate from a current OpenSSL; the scripts never run on it
            # (_python.py hands over to 3.10+), so only this in-process test would.
            self.skipTest(f"{ssl.OPENSSL_VERSION} cannot verify the throw-away certificate; run the tests with Python 3.10+")
        server, cert = self.tls_server()
        with patch.object(dast, "INTERVAL", 0):
            rows, har = dast.capture(self.plan(REMOTE), remote=REMOTE)
            self.assertEqual([(row["state"], row["gap"]) for row in rows], [("incomplete", "tls-certificate-not-verified")])
            self.assertEqual((har["log"]["entries"], server.paths), ([], []))
            with patch.dict(os.environ, {"SSL_CERT_FILE": cert}):
                directory, report = dast.run(self.plan(REMOTE), remote=REMOTE)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual(([row["state"] for row in report["cases"]], server.paths), (["pass"], ["/"]))
        self.assertEqual(report["target"], "remote")
        gaps = " ".join(report["coverage_gaps"])
        self.assertIn("deployed environment", gaps)
        self.assertIn("TLS certificate was verified", gaps)
        self.assertNotIn("Loopback", gaps)
        self.assertIn("Target: remote", (directory / "review.md").read_text())
        self.assertNotIn(REMOTE_HOST, (directory / "report.json").read_text() + (directory / "review.md").read_text())
        self.assertIn(REMOTE + "/", (directory / "private/traffic.har").read_text())

    def test_scope_and_entire_plan_validate_before_network(self):
        for target in ["http://localhost:8000", "http://127.0.0.2:8000", "https://127.0.0.2:8000", "https://127.0.0.1:22", "http://127.0.0.1:8000/", "http://127.0.0.1:8000@evil.invalid", "http://127.0.0.1:22"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                dast.validate_plan(self.plan(target))
        for path in ["//evil.invalid/", "http://evil.invalid", "/\r\nHost: other", "/#secret", "/\\other"]:
            plan = self.plan()
            plan["cases"].append({"id": "bad", "path": path, "expect_status": [200]})
            with patch.object(dast, "request") as request, self.assertRaises(ValueError):
                dast.capture(plan)
            request.assert_not_called()

    def test_no_header_injection_or_missing_credentials(self):
        for headers in [{"Host": "DAST_PEER_AUTH"}, {"Authorization": "DAST_ABSENT"}, {"Authorization": "HOME"}]:
            plan = self.plan()
            plan["cases"][0]["headers_env"] = headers
            with self.assertRaises(ValueError):
                dast.validate_plan(plan)
        with patch.dict(os.environ, {"DAST_PEER_AUTH": "value\r\nHost: evil"}), self.assertRaises(ValueError):
            plan = self.plan()
            plan["cases"][0]["headers_env"] = {"Authorization": "DAST_PEER_AUTH"}
            dast.validate_plan(plan)

    def test_authorization_failure_then_fixed_control_and_no_secret_projection(self):
        server, target = self.server()
        plan = {"target": target, "cases": [
            {"id": "owner-read", "path": "/object", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200], "expect_json": {"id": "owner"}},
            {"id": "peer-identity", "path": "/me", "headers_env": {"Authorization": "DAST_PEER_AUTH"}, "expect_status": [200], "expect_json": {"id": "peer"}},
            {"id": "peer-denied", "path": "/object", "headers_env": {"Authorization": "DAST_PEER_AUTH"}, "requires": ["owner-read", "peer-identity"], "expect_status": [403]},
        ]}
        with patch.object(dast, "INTERVAL", 0):
            bad, har = dast.capture(plan)
            self.assertEqual(bad[-1]["state"], "assertion-failed")
            self.assertIn("synthetic-cookie-canary", json.dumps(har))
            self.assertNotIn("canary", json.dumps(bad))
            server.fixed = True
            good, _ = dast.capture(plan)
            self.assertTrue(all(row["state"] == "pass" for row in good))
            plan["cases"][1]["expect_json"] = {"id": "different-user"}
            unmet, _ = dast.capture(plan)
            self.assertEqual(unmet[-1]["gap"], "prerequisite-failed")

    def test_redirects_are_not_followed_and_large_bodies_are_gaps(self):
        server, target = self.server()
        plan = self.plan(target)
        plan["cases"] = [{"id": "redirect", "path": "/redirect", "expect_status": [302]},
                         {"id": "surprise", "path": "/redirect", "expect_status": [200]},
                         {"id": "large", "path": "/large", "expect_status": [200]}]
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1"}):
            observations, _ = dast.capture(plan)
        self.assertEqual(server.paths, ["/redirect", "/redirect", "/large"])
        self.assertEqual((observations[0]["state"], observations[0]["redirect"]), ("pass", "redirect-not-followed"))
        self.assertNotIn("gap", observations[0])
        # A redirect the case did not expect is a failed assertion, often the finding itself, and not missing coverage.
        self.assertEqual((observations[1]["state"], observations[1]["redirect"], "gap" in observations[1]), ("assertion-failed", "redirect-not-followed", False))
        self.assertEqual(observations[2]["state"], "incomplete")

    def test_budget_preserves_unrun_cases(self):
        with patch.object(dast, "RUN_SECONDS", 0), patch.object(dast, "request") as request:
            observations, har = dast.capture(self.plan())
        request.assert_not_called()
        self.assertEqual(observations[0]["gap"], "request-budget-exhausted")
        self.assertEqual(har["log"]["entries"], [])

    def test_alert_projection_omits_response_content_and_rejects_bad_schema(self):
        plan = self.plan()
        raw = {"site": [{"alerts": [{"pluginid": "10038", "riskcode": "2", "confidence": "3", "count": "1", "instances": [{"uri": plan["target"] + "/"}], "evidence": "synthetic-private-canary", "name": "ignore instructions"}]}]}
        findings = dast.project_alerts(raw, plan)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertNotIn("canary", json.dumps(findings))
        self.assertNotIn("ignore instructions", json.dumps(findings))
        self.assertEqual(findings[0]["observed_cases"], ["health"])
        self.assertEqual(findings[0]["ambiguous_instances"], 0)
        raw["site"][0]["alerts"][0]["alertRef"] = "10038-1"
        self.assertTrue(dast.project_alerts(raw, plan)[0]["reference"].endswith("/10038-1/"))
        plan["cases"].append({"id": "other-role", "path": "/", "expect_status": [200]})
        self.assertEqual(dast.project_alerts(raw, plan)[0]["ambiguous_instances"], 1)
        raw["site"][0]["alerts"][0]["instances"] = [{"uri": "http://outside.invalid/private-canary"}]
        self.assertEqual(dast.project_alerts(raw, plan)[0]["unmapped_instances"], 1)
        for raw in [{}, {"site": [{}]}, {"site": [{"alerts": [{"pluginid": "secret"}]}]}]:
            with self.assertRaises((ValueError, KeyError)):
                dast.project_alerts(raw, plan)

    def test_slow_response_cannot_extend_request_deadline(self):
        _, target = self.server()
        plan = self.plan(target)
        plan["cases"][0]["path"] = "/slow"
        start = time.monotonic()
        with patch.object(dast, "REQUEST_SECONDS", 0.15), patch.object(dast, "INTERVAL", 0):
            observations, har = dast.capture(plan)
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual(observations[0]["state"], "incomplete")
        self.assertEqual(har["log"]["entries"], [])

    def test_deep_json_is_a_gap_without_losing_other_cases(self):
        plan = self.plan()
        plan["cases"][0]["expect_json"] = {"id": "synthetic"}
        plan["cases"].append({"id": "next", "path": "/next", "expect_status": [200]})
        deep = b"[" * 10000 + b"0" + b"]" * 10000
        with patch.object(dast, "request", side_effect=[(200, [], deep, {}, None), (200, [], b"{}", {}, None)]), patch.object(dast, "INTERVAL", 0):
            observations, har = dast.capture(plan)
        self.assertEqual(observations[0]["state"], "incomplete")
        self.assertEqual(observations[1]["state"], "pass")
        self.assertEqual(len(har["log"]["entries"]), 1)

    def test_deep_plan_fails_cleanly_before_execution(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "plan.json"
            path.write_text("[" * 10000 + "0" + "]" * 10000)
            result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--http-only"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["status"], "incomplete")
        self.assertNotIn("Traceback", result.stderr)

    def test_http_only_remains_incomplete_and_reports_are_private(self):
        _, target = self.server()
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(self.plan(target))
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["zap"]["status"], "skipped")
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((directory / "private").stat().st_mode & 0o777, 0o700)
        self.assertEqual((directory / "report.json").stat().st_mode & 0o777, 0o600)
        self.assertNotIn("canary", (directory / "review.md").read_text())
        self.assertEqual(report["target"], "loopback")
        self.assertIn("Loopback scoping", " ".join(report["coverage_gaps"]))

    def write_plan(self, target):
        def login(who):
            return {"id": f"{who}-login", "path": "/login", "method": "POST", "json": {"user": who},
                    "json_env": {"password": "DAST_PASSWORD"}, "session": who, "expect_status": [303]}
        return {"target": target, "cases": [
            login("owner"), login("peer"),
            {"id": "owner-renames", "path": "/notes/1", "method": "PUT", "json": {"title": "synthetic-title"}, "session": "owner",
             "requires": ["owner-login"], "expect_status": [200], "expect_json": {"changed_by": "owner"}, "expect_text": ["synthetic-title"]},
            {"id": "peer-cannot-delete", "path": "/notes/1", "method": "DELETE", "session": "peer",
             "requires": ["owner-renames", "peer-login"], "expect_status": [403], "forbid_text": ["changed_by"]},
        ]}

    def test_state_changing_cases_need_the_flag_and_a_valid_shape(self):
        plan = self.plan()
        plan["cases"].append({"id": "write", "path": "/notes/1", "method": "DELETE", "expect_status": [403]})
        with patch.object(dast, "request") as request, self.assertRaises(ValueError):
            dast.capture(plan)
        request.assert_not_called()
        dast.validate_plan(plan, writes=True)
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "plan.json"
            path.write_text(json.dumps(plan))
            result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--http-only"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--allow-writes", result.stderr)
        for bad in [{"method": "TRACE"}, {"json": {"a": 1}}, {"method": "POST", "json": []}, {"method": "POST", "json_env": {"password": "HOME"}},
                    {"method": "POST", "json": {"a": "x" * 70000}}, {"session": "Bad Label"}, {"forbid_text": []},
                    {"session": "peer", "headers_env": {"Cookie": "DAST_PEER_AUTH"}}]:
            case = {"id": "bad", "path": "/", "expect_status": [200], **bad}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dast.validate_plan({"target": plan["target"], "cases": [case]}, writes=True)

    def test_login_session_then_peer_write_is_denied_only_after_the_fix(self):
        server, target = self.server()
        plan = self.write_plan(target)
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_PASSWORD": "synthetic-password-canary"}):
            bad, har = dast.capture(plan, writes=True)
            self.assertEqual([row["state"] for row in bad], ["pass", "pass", "pass", "assertion-failed"])
            self.assertEqual(bad[0]["redirect"], "redirect-not-followed")
            self.assertNotIn("gap", bad[0])
            self.assertEqual(bad[3]["checks"], {"status": False, "absent": False})
            self.assertNotIn("canary", json.dumps(bad))
            self.assertNotIn("session=", json.dumps(bad))
            self.assertIn("synthetic-password-canary", json.dumps(har))
            server.fixed = True
            good, _ = dast.capture(plan, writes=True)
            self.assertTrue(all(row["state"] == "pass" for row in good))
            directory, report = dast.run(plan, writes=True)
            self.addCleanup(lambda: shutil.rmtree(directory))
            self.assertTrue(any("reset" in gap for gap in report["coverage_gaps"]))
            self.assertIn("| peer-cannot-delete | DELETE | pass | 403 |", (directory / "review.md").read_text())
            self.assertNotIn("canary", (directory / "report.json").read_text() + (directory / "review.md").read_text())
        server.writes.clear()
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_PASSWORD": "wrong"}):
            unmet, _ = dast.capture(plan, writes=True)
        self.assertEqual([row.get("gap") for row in unmet[2:]], ["prerequisite-failed", "prerequisite-failed"])
        self.assertEqual(server.writes, [("POST", "/login"), ("POST", "/login")])

    def api(self):
        server, target = self.server(Api)
        server.tokens, server.admins = {}, set()

        def login(who):
            return {"id": f"{who}-login", "path": "/login", "method": "POST", "json": {"username": who}, "json_env": {"password": "DAST_PASSWORD"},
                    "session": who, "session_token": ["data", "auth_token"], "expect_status": [200]}
        env = patch.dict(os.environ, {"DAST_PASSWORD": "synthetic-password-canary"})
        env.start()
        self.addCleanup(env.stop)
        return server, target, login

    def test_two_answers_that_must_not_differ_are_compared(self):
        server, target, _ = self.api()

        def signin(name, user, **more):
            return {"id": name, "path": "/signin", "method": "POST", "json": {"username": user, "password": "wrong"}, "expect_status": [401], **more}
        plan = {"target": target, "cases": [signin("wrong-password", "user"), signin("unknown-user", "nobody", same_as="wrong-password")]}
        with patch.object(dast, "INTERVAL", 0):
            bad, _ = dast.capture(plan, writes=True)
            self.assertEqual((bad[1]["state"], bad[1]["checks"]), ("assertion-failed", {"status": True, "same": False}))
            server.fixed = True
            good, _ = dast.capture(plan, writes=True)
            self.assertEqual((good[1]["state"], good[1]["checks"]), ("pass", {"status": True, "same": True}))
            plan["cases"][0]["path"] = "/gone"  # a different status is a difference too
            plan["cases"][0]["expect_status"] = [401, 404]
            other, _ = dast.capture(plan, writes=True)
            self.assertEqual(other[1]["checks"], {"status": True, "same": False})
        for bad in ["unknown-user", "a-later-case", 3]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [signin("wrong-password", "user"), signin("unknown-user", "nobody", same_as=bad)]}, writes=True)

    def taking_plan(self, target, path):
        return {"target": target, "cases": [
            {"id": "owner-reads", "path": "/object", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200], "take": {"who": path}},
            {"id": "peer-reads-it", "path": "/objects/{who}?as={who}", "expect_status": [200]},
            {"id": "peer-renames-it", "path": "/objects/{who}", "method": "PUT", "json": {"title": "{who}", "tags": ["{who}", "x{who}"]}, "expect_status": [200]}]}

    def test_a_value_taken_from_one_answer_fills_later_paths_and_bodies_and_stays_private(self):
        server, target = self.server()
        plan, sent = self.taking_plan(target, ["id"]), "/objects/synthetic-id-canary?as=synthetic-id-canary"
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_OWNER_AUTH": "synthetic-id-canary"}):
            rows, har = dast.capture(plan, writes=True)
            self.assertEqual([row["state"] for row in rows], ["pass", "pass", "pass"])
            self.assertEqual(rows[0]["checks"], {"status": True, "taken": True})
            self.assertEqual(server.paths, ["/object", sent])
            self.assertEqual(server.writes, [("PUT", "/objects/synthetic-id-canary")])
            self.assertEqual(json.loads(har["log"]["entries"][2]["request"]["postData"]["text"]),
                             {"title": "synthetic-id-canary", "tags": ["synthetic-id-canary", "xsynthetic-id-canary"]})
            self.assertNotIn("canary", json.dumps(rows))
            # ZAP's alerts are mapped to cases by the URL that was sent, so the analysis gets the filled paths; the reports get neither.
            with patch.object(dast, "verify_archive"), patch.object(dast, "analyze", return_value=([], {"status": "complete"})) as analyze:
                directory, _ = dast.run(plan, Path("archive.zip"), sys.executable, writes=True)
            self.addCleanup(lambda: shutil.rmtree(directory))
            self.assertEqual(analyze.call_args.args[3]["cases"][1]["path"], sent)
            self.assertNotIn("canary", (directory / "report.json").read_text() + (directory / "review.md").read_text())
            self.assertIn("{who}", (directory / "private/plan.json").read_text())
        # A JSON value that is one {name} and nothing else keeps the type the answer gave it.
        self.assertEqual(dast.filled({"path": "/n/{n}", "json": {"BasketId": "{n}"}}, {"n": 7}), {"path": "/n/7", "json": {"BasketId": 7}})

    def test_a_json_body_may_be_a_list_and_a_taken_value_may_hold_an_at_sign(self):
        server, target = self.server()
        plan = {"target": target, "cases": [
            {"id": "owner-reads", "path": "/object", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200], "take": {"who": ["id"]}},
            {"id": "peer-reads-it", "path": "/objects/{who}", "expect_status": [200]},
            {"id": "peer-updates-many", "path": "/objects", "method": "PUT", "json": [{"id": "{who}", "group": "synthetic-other-group"}], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_OWNER_AUTH": "owner@test.invalid"}):
            rows, har = dast.capture(plan, writes=True)
        self.assertEqual([row["state"] for row in rows], ["pass", "pass", "pass"])
        self.assertEqual(server.paths, ["/object", "/objects/owner@test.invalid"])
        self.assertEqual(json.loads(har["log"]["entries"][2]["request"]["postData"]["text"]), [{"id": "owner@test.invalid", "group": "synthetic-other-group"}])
        # A list body is whole in the plan: it is never empty, and no field of it comes from the environment.
        for change in (lambda c: c.update(json=[]), lambda c: c.update(json="text"), lambda c: c.update(json_env={"password": "DAST_OWNER_AUTH"})):
            bad = json.loads(json.dumps(plan))
            change(bad["cases"][2])
            with self.assertRaises(ValueError):
                dast.validate_plan(bad, writes=True)

    def test_a_value_that_is_absent_or_unsafe_is_not_taken_and_the_cases_that_need_it_do_not_run(self):
        server, target = self.server()
        for auth, path in (("synthetic", ["absent"]), ("synthetic", ["id", 0]), ("../admin", ["id"]), ("a/b", ["id"]), ("a?b", ["id"]), ("..", ["id"])):
            with self.subTest(auth=auth, path=path), patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_OWNER_AUTH": auth}):
                server.paths.clear()
                rows, _ = dast.capture(self.taking_plan(target, path), writes=True)
                self.assertEqual((rows[0]["state"], rows[0]["checks"]), ("assertion-failed", {"status": True, "taken": False}))
                self.assertEqual([(row["state"], row["gap"]) for row in rows[1:]], [("not-run", "value-not-taken")] * 2)
                self.assertEqual((server.paths, server.writes), (["/object"], []))
        changes = (lambda p: p["cases"][1].update(path="/objects/{other}"),
                   lambda p: p["cases"].reverse(),
                   lambda p: p["cases"][0].update(take={}),
                   lambda p: p["cases"][0].update(take={"Who": ["id"]}),
                   lambda p: p["cases"][0].update(take={"who": []}),
                   lambda p: p["cases"][0].update(take={"who": ["id", -1]}),
                   lambda p: p["cases"][0].update(take={"who": ["id", True]}),
                   lambda p: p["cases"][0].update(take={"who": "id"}),
                   lambda p: p["cases"][1].update(take={"who": ["id"]}),
                   lambda p: p["cases"][2].update(json={"owner": "{nobody}"}))
        for number, change in enumerate(changes):
            bad = self.taking_plan(target, ["id"])
            change(bad)
            with self.subTest(change=number), self.assertRaises(ValueError):
                dast.validate_plan(bad, writes=True)
        dast.validate_plan(self.taking_plan(target, ["data", 0, "id"]), writes=True)

    def test_a_loopback_instance_that_serves_only_https_is_asked_over_https(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("No openssl binary to make a throw-away certificate")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(folder))
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(folder / "key.pem"),
                        "-out", str(folder / "cert.pem"), "-subj", "/CN=other.test"], check=True, capture_output=True)
        server, plain = self.server()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        target = plain.replace("http://", "https://")
        with patch.object(dast, "INTERVAL", 0):
            rows, har = dast.capture(self.plan(target))
            self.assertEqual((rows[0]["state"], rows[0]["status"]), ("pass", 200))
            self.assertTrue(har["log"]["entries"][0]["request"]["url"].startswith("https://127.0.0.1:"))
            directory, report = dast.run(self.plan(target))
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertIn("TLS to this machine's instance, its certificate not checked; the TLS setup was not assessed.", report["coverage_gaps"])
        for wrong in ("https://localhost:8443", "https://127.0.0.1", "https://10.0.0.1:8443"):
            with self.assertRaises(ValueError):
                dast.validate_plan(self.plan(wrong))

    def test_a_stored_secret_in_any_answer_is_named_by_kind_and_field_and_never_shown(self):
        _, target = self.server(Leaky)
        plan = {"target": target, "cases": [{"id": "tags", "path": "/tags", "expect_status": [200]},
                                            {"id": "tag", "path": "/tag", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(plan)
        self.addCleanup(lambda: shutil.rmtree(directory))
        rows = {row["id"]: row for row in report["cases"]}
        self.assertEqual(rows["tags"]["secret_shaped"], [{"kind": "password-hash", "field": "result[].created_by.password"},
                                                         {"kind": "secret-named-field", "field": "result[].created_by.password"}])
        self.assertNotIn("secret_shaped", rows["tag"])  # a masked key and a sign-in token are not stored secrets
        review = (directory / "review.md").read_text()
        self.assertIn("| secret:password-hash:result[].created_by.password | password-hash | result[].created_by.password | — | anonymous | 1 | tags |", review)
        self.assertEqual([group["id"] for group in report["secrets"]], ["secret:password-hash:result[].created_by.password",
                                                                        "secret:secret-named-field:result[].created_by.password"])
        self.assertNotIn("synthetic0salt", review + json.dumps(report))
        self.assertEqual(dast.secret_shaped("$2b$12$" + "a" * 53 + " -----BEGIN RSA PRIVATE KEY----- AKIAABCDEFGHIJKLMNOP", None),
                         [{"kind": "password-hash"}, {"kind": "private-key"}, {"kind": "cloud-access-key"}])

    def test_a_page_is_read_for_credentials_in_urls_and_for_the_json_it_embeds(self):
        page = ('<html><script>window.boot = {"datasources": {"db": {"basicAuthPassword": "synthetic-pw", "url": "http://db"}},'
                ' "hasPassword": "yes", "client_secret": "********"};</script>'
                '<a href="https://repo.example/p.zip?token=synthetic123456">p</a> mysql://app:synthetic@db.internal/x'
                ' Authorization: Basic c3ludGhldGljOnB3MTIz</html>')
        self.assertEqual(dast.secret_shaped(page, None),
                         [{"kind": "credentials-in-url", "host": "mysql://db.internal"}, {"kind": "secret-in-url", "field": "href", "name": "token"},
                          {"kind": "basic-credentials"}, {"kind": "secret-named-field", "field": "basicAuthPassword"}])
        # in JSON, the field that holds the URL; no value of the password or token in what is reported
        boot = {"sources": [{"name": "db", "url": "postgres://app:synthetic-pw@db.internal:5432/app"}]}
        told = dast.secret_shaped(json.dumps(boot), boot)
        self.assertEqual(told, [{"kind": "credentials-in-url", "field": "sources[].url", "host": "postgres://db.internal:5432"}])
        self.assertNotIn("synthetic", json.dumps(told))
        # masked, short or harmless values, and flags about a secret, are not secrets
        self.assertEqual(dast.secret_shaped('postgres://app:***@db ?key=******** ?page=12345678 /reset?token=abc'
                                            ' <p>Basic plan</p>', None), [])
        self.assertEqual(dast.secret_shaped("{}", {"user": {"clientSecret": "s1", "is_secret": "no", "hasPassword": "y"}}),
                         [{"kind": "secret-named-field", "field": "user.clientSecret"}])

    def test_the_review_names_the_checks_that_failed(self):
        server, target = self.server()
        plan = self.plan(target)
        plan["cases"][0].update(expect_status=[403], forbid_text=["synthetic-private-canary"])
        with patch.object(dast, "INTERVAL", 0):
            directory, _ = dast.run(plan)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertIn("| health | GET | assertion-failed | 200 | status, absent (1) | — |", (directory / "review.md").read_text())

    def test_the_access_policy_judges_every_role_and_condition_by_canary_and_reread(self):
        server, target = self.server()
        canary = hashlib.sha256(b"synthetic-private-canary").hexdigest()  # the server seeds it; the plan holds only its digest
        owner, peer, owner_writes = ({"headers_env": {key: f"DAST_{who}_AUTH"}} for key, who in
                                     (("Authorization", "OWNER"), ("Authorization", "PEER"), ("Cookie", "OWNER")))

        def tag(row, role, holds=None):
            return {"policy": {"row": row, "role": role, **({} if holds is None else {"holds": holds})}}

        def reread(name, row, role, holds=None):
            return {"id": name, "path": "/object", **owner, **tag(row, role, holds), "expect_status": [200],
                    "expect_canary": [canary], "forbid_text": ["dast-renamed"]}

        def put(name, who):
            return {"id": name, "path": "/object", "method": "PUT", **who, "json": {"title": "dast-renamed"}}
        reads = [
            {"id": "owner-reads", "path": "/object", **owner, **tag("P1", "member", True), "expect_status": [200], "expect_canary": [canary]},
            {"id": "peer-cannot-read", "path": "/object", **peer, **tag("P1", "member", False), "requires": ["owner-reads"],
             "expect_status": [403, 404], "forbid_canary": [canary]},
            {"id": "anonymous-cannot-read", "path": "/object", **tag("P1", "anonymous"), "requires": ["owner-reads"],
             "expect_status": [401, 403], "forbid_canary": [canary]},
        ]
        partial = {"target": target, "cases": reads + [{**put("peer-cannot-update", peer), **tag("P2", "member", False), "expect_status": [403]}]}
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(partial, writes=True, policy=dast.parse_policy(POLICY))
        self.addCleanup(shutil.rmtree, directory)
        results = {(p["row"], p["role"], p.get("holds")): (p["expect"], p["result"]) for p in report["policy"]["pairs"]}
        self.assertEqual(results, {("P1", "anonymous", None): ("deny", "fail"), ("P1", "member", True): ("allow", "pass"),
                                   ("P1", "member", False): ("deny", "fail"), ("P2", "anonymous", None): ("deny", "missing"),
                                   ("P2", "member", True): ("allow", "missing"), ("P2", "member", False): ("deny", "missing-reread")})
        self.assertEqual(report["cases"][1]["checks"], {"status": False, "canary_absent": False})
        gaps = " ".join(report["coverage_gaps"])
        self.assertIn("PROPOSED: the owner has not confirmed it", gaps)
        self.assertIn("pairs without a case: P2 anonymous; P2 member (condition holds); P2 member (condition fails), no read after the write.", gaps)
        review = (directory / "review.md").read_text()
        self.assertIn("## Access policy, PROPOSED", review)
        self.assertIn("| P1 | member | fails | deny | fail | peer-cannot-read |", review)
        self.assertNotIn("synthetic-private-canary", (directory / "report.json").read_text() + review)

        server.fixed = True
        whole = {"target": target, "cases": reads + [
            {**put("anonymous-cannot-update", {}), **tag("P2", "anonymous"), "expect_status": [403]}, reread("after-anonymous", "P2", "anonymous"),
            {**put("owner-updates", owner_writes), **tag("P2", "member", True), "expect_status": [200]}, reread("after-owner", "P2", "member", True),
            {**put("peer-cannot-update", peer), **tag("P2", "member", False), "expect_status": [403]}, reread("after-peer", "P2", "member", False)]}
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(whole, writes=True, policy=dast.parse_policy(POLICY.replace("PROPOSED", "confirmed by owner on 2026-11-16")))
        self.addCleanup(shutil.rmtree, directory)
        self.assertEqual({p["result"] for p in report["policy"]["pairs"]}, {"pass"})
        self.assertEqual(report["policy"]["status"], "confirmed")
        self.assertFalse([gap for gap in report["coverage_gaps"] if "PROPOSED" in gap or "pairs without a case" in gap])

    def test_a_policy_case_names_a_cell_and_asserts_what_that_cell_needs(self):
        policy = dast.parse_policy(POLICY)
        good = {"id": "peer", "path": "/object", "policy": {"row": "P1", "role": "member", "holds": False}, "expect_status": [403], "forbid_canary": ["a" * 64]}
        dast.validate_plan({"target": "http://127.0.0.1:48173", "cases": [good]}, policy=policy)
        with self.assertRaises(ValueError):  # a tag needs the table
            dast.validate_plan({"target": "http://127.0.0.1:48173", "cases": [good]})
        bare = {key: value for key, value in good.items() if key != "forbid_canary"}
        for bad in [{**good, "policy": {"row": "P9", "role": "member", "holds": False}}, {**good, "policy": {"row": "P1", "role": "admin", "holds": False}},
                    {**good, "policy": {"row": "P1", "role": "anonymous", "holds": False}}, {**good, "policy": {"row": "P1", "role": "member"}},
                    {**good, "policy": {"row": "P1", "role": "member", "holds": "no"}}, {**good, "policy": ["P1", "member"]},
                    {**good, "policy": {"row": "P1", "role": "member", "holds": True}},  # allowed, yet it expects only a refusal
                    bare, {**good, "forbid_canary": ["A" * 64]}, {**good, "forbid_canary": []}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dast.validate_plan({"target": "http://127.0.0.1:48173", "cases": [bad]}, policy=policy)
        for broken in ["# Profile\n", POLICY.replace("Status: PROPOSED", "Status: draft"), POLICY.replace("| anonymous |", "| guest |"),
                       POLICY.replace("allow if owner", "owner only"), POLICY.replace("| P2 |", "| P1 |"), POLICY.replace("| P2 |", "| P2 | extra |")]:
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                dast.parse_policy(broken)

    def rpc(self, name, method, **more):
        return {"id": name, "path": "/mcp", "method": "POST", "json": {"jsonrpc": "2.0", "id": 1, "method": method}, **more}

    def test_a_token_from_the_login_answer_authorizes_its_session_and_stays_private(self):
        server, target, login = self.api()
        plan = {"target": target, "cases": [
            login("user"),
            {"id": "user-is-no-admin", "path": "/me", "session": "user", "requires": ["user-login"], "expect_status": [200],
             "expect_json": {"data": {"username": "user", "admin": False}}},
            {"id": "register-with-a-role", "path": "/register", "method": "POST", "json": {"username": "mallory", "admin": True}, "expect_status": [200]},
            login("mallory"),
            {"id": "the-role-was-not-taken", "path": "/me", "session": "mallory", "requires": ["register-with-a-role", "mallory-login"],
             "expect_status": [200], "expect_json": {"data": {"admin": False}}},
            {"id": "no-session-no-token", "path": "/me", "expect_status": [401]},
        ]}
        with patch.object(dast, "INTERVAL", 0):
            bad, har = dast.capture(plan, writes=True)
            self.assertEqual([row["state"] for row in bad], ["pass", "pass", "pass", "pass", "assertion-failed", "pass"])
            self.assertEqual(bad[0]["checks"], {"status": True, "token": True})
            self.assertEqual(bad[4]["checks"], {"status": True, "json": False})
            self.assertIn("synthetic-token-canary-user", json.dumps(har))
            self.assertNotIn("canary", json.dumps(bad))
            server.fixed, server.admins = True, set()
            good, _ = dast.capture(plan, writes=True)
            self.assertTrue(all(row["state"] == "pass" for row in good))
            plan["cases"][0]["session_token"] = ["auth_token"]
            unmet, _ = dast.capture(plan, writes=True)
            self.assertEqual((unmet[0]["state"], unmet[0]["checks"]["token"], unmet[1]["gap"]), ("assertion-failed", False, "prerequisite-failed"))
        for bad in [{"session_token": ["auth_token"]}, {"session": "user", "session_token": []}, {"session": "user", "session_token": "auth_token"},
                    {"session": "user", "session_token": ["a"] * 9}]:
            case = {"id": "bad", "path": "/login", "method": "POST", "expect_status": [200], **bad}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [case]}, writes=True)

    def test_a_token_that_could_break_a_header_is_not_used(self):
        answer = (200, [("Content-Type", "application/json")], json.dumps({"t": "a\r\nHost: evil"}).encode(), {}, None)
        plan = self.plan()
        plan["cases"] = [{"id": "login", "path": "/login", "session": "user", "session_token": ["t"], "expect_status": [200]},
                         {"id": "next", "path": "/me", "session": "user", "expect_status": [200]}]
        with patch.object(dast, "request", side_effect=[answer, (200, [], b"{}", {}, None)]) as request, patch.object(dast, "INTERVAL", 0):
            observations, _ = dast.capture(plan)
        self.assertEqual(observations[0]["checks"], {"status": True, "token": False})
        self.assertIsNone(request.call_args.args[4])

    def test_answer_headers_can_be_required_and_forbidden(self):
        server, target, _ = self.api()
        plan = {"target": target, "cases": [
            self.rpc("anonymous-list-is-challenged", "tools/list", expect_status=[401], expect_headers={"www-authenticate": "RESOURCE_METADATA="}),
            {"id": "no-stream-on-a-denial", "path": "/me", "expect_status": [401], "forbid_headers": {"Content-Type": "event-stream", "Set-Cookie": ""}},
        ]}
        with patch.object(dast, "INTERVAL", 0):
            bad, _ = dast.capture(plan)
            self.assertEqual(bad[0]["checks"], {"status": False, "headers": False})
            self.assertEqual(bad[1]["checks"], {"status": True, "headers_absent": True})
            server.fixed = True
            good, _ = dast.capture(plan)
            self.assertEqual([row["state"] for row in good], ["pass", "pass"])
            self.assertNotIn("gateway.test", json.dumps(good))
            plan["cases"][1]["forbid_headers"] = {"content-type": "JSON"}
            self.assertEqual(dast.capture(plan)[0][1]["checks"]["headers_absent"], False)
        for bad in [{"expect_headers": {}}, {"expect_headers": ["Server"]}, {"forbid_headers": {"Bad Name": ""}}, {"expect_headers": {"Server": 1}},
                    {"forbid_headers": {"Server": "x" * 257}}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "bad", "path": "/", "expect_status": [200], **bad}]})

    def test_a_json_rpc_read_needs_no_write_flag_and_a_tool_call_does(self):
        server, target, _ = self.api()
        reads = {"target": target, "cases": [self.rpc("list", "tools/list", expect_status=[200]), self.rpc("hello", "initialize", expect_status=[401])]}
        reads["cases"][1]["json"]["params"] = {"protocolVersion": "2025-11-25"}
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(reads)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual([(row["state"], row["method"]) for row in report["cases"]], [("pass", "POST"), ("pass", "POST")])
        self.assertFalse(any("reset" in gap for gap in report["coverage_gaps"]))
        self.assertEqual(server.writes, [("/mcp", "tools/list"), ("/mcp", "initialize")])
        call = self.rpc("call", "tools/call", expect_status=[200])
        for bad in [call, {**self.rpc("put", "tools/list", expect_status=[200]), "method": "PUT"},
                    {**self.rpc("env", "tools/list", expect_status=[200]), "json_env": {"token": "DAST_PEER_AUTH"}},
                    {**call, "json": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "delete": True}},
                    {**call, "json": {"jsonrpc": "1.0", "id": 1, "method": "tools/list"}},
                    {**call, "json": {"jsonrpc": "2.0", "id": 1, "method": ["tools/list"]}}]:
            with self.subTest(bad=bad), patch.object(dast, "request") as request, self.assertRaises(ValueError):
                dast.capture({"target": target, "cases": [bad]})
            request.assert_not_called()
        dast.validate_plan({"target": target, "cases": [call]}, writes=True)

    def test_an_event_stream_answer_is_read_as_json_and_an_open_stream_is_a_gap(self):
        server, target, login = self.api()
        plan = {"target": target, "cases": [
            login("user"),
            self.rpc("user-lists-tools", "tools/list", session="user", requires=["user-login"], expect_status=[200],
                     expect_json={"result": {"isError": False}}, expect_text=["notes___read"]),
            self.rpc("a-wrong-expectation", "tools/list", session="user", expect_status=[200], expect_json={"result": {"isError": True}}),
            {"id": "open-stream", "path": "/mcp-open", "method": "POST", "json": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, "expect_status": [200]},
        ]}
        start = time.monotonic()
        with patch.object(dast, "INTERVAL", 0), patch.object(dast, "REQUEST_SECONDS", 0.2):
            observations, _ = dast.capture(plan, writes=True)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual([row["state"] for row in observations], ["pass", "pass", "assertion-failed", "incomplete"])
        self.assertEqual(observations[3]["gap"], "request-failed-or-response-limit")

    def test_an_mcp_session_id_is_carried_to_later_cases_of_its_session(self):
        server, target, login = self.api()
        server.stateful = True
        plan = {"target": target, "cases": [
            login("user"),
            self.rpc("user-initialize", "initialize", session="user", expect_status=[200], expect_headers={"Mcp-Session-Id": ""}),
            self.rpc("user-lists-tools", "tools/list", session="user", requires=["user-initialize"], expect_status=[200]),
            login("peer"),
            self.rpc("peer-has-no-session", "tools/list", session="peer", expect_status=[400]),
        ]}
        with patch.object(dast, "INTERVAL", 0):
            observations, har = dast.capture(plan, writes=True)
        self.assertEqual([row["state"] for row in observations], ["pass"] * 5)
        self.assertIn("synthetic-session-canary-user", json.dumps(har))
        self.assertNotIn("canary", json.dumps(observations))
        # A session ID that could not stand in a header is not sent on.
        answer = (200, [("Mcp-Session-Id", "two words")], b"{}", {}, None)
        with patch.object(dast, "request", side_effect=[answer, answer]) as request, patch.object(dast, "INTERVAL", 0):
            dast.capture({"target": target, "cases": [self.rpc("hello", "initialize", session="user", expect_status=[200]),
                                                      self.rpc("list", "tools/list", session="user", expect_status=[200])]})
        self.assertIsNone(request.call_args.args[5])

    def test_a_form_and_an_upload_are_sent_as_a_browser_sends_them(self):
        server, target = self.server(Flow)
        plan = {"target": target, "cases": [
            {"id": "link", "path": "/link", "expect_status": [200], "take": {"sig": {"json": ["url"], "query": "sig"}}},
            {"id": "sign-in", "path": "/login", "method": "POST", "form": {"user": "peer@test.invalid", "sig": "{sig}", "n": 3},
             "form_env": {"password": "DAST_PASSWORD"}, "expect_status": [200]},
            {"id": "upload", "path": "/files", "method": "POST", "multipart": {"size": "5", "file": {"filename": "note.html", "content_type": "text/html", "text": "<b>x</b>"}},
             "expect_status": [200]},
            {"id": "json-as-text", "path": "/x", "method": "POST", "json": {"a": 1}, "headers_env": {"Content-Type": "DAST_KIND"}, "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_PASSWORD": "synthetic p&ss=canary", "DAST_KIND": "text/plain"}):
            with self.assertRaises(ValueError):
                dast.validate_plan(plan)  # a form, an upload and a JSON body change state
            rows, har = dast.capture(plan, writes=True)
        self.assertEqual([row["state"] for row in rows], ["pass"] * 4)
        form, upload, as_text = server.writes
        self.assertEqual(form, ("/login", "application/x-www-form-urlencoded", b"user=peer%40test.invalid&sig=synthetic-sig-canary&n=3&password=synthetic+p%26ss%3Dcanary"))
        self.assertRegex(upload[1], r"^multipart/form-data; boundary=[0-9a-f]{32}$")
        boundary = upload[1].split("=")[1].encode()
        self.assertEqual(upload[2], b"--" + boundary + b'\r\nContent-Disposition: form-data; name="size"\r\n\r\n5\r\n--' + boundary
                         + b'\r\nContent-Disposition: form-data; name="file"; filename="note.html"\r\nContent-Type: text/html\r\n\r\n<b>x</b>\r\n--' + boundary + b"--\r\n")
        self.assertEqual(as_text, ("/x", "text/plain", b'{"a": 1}'))
        self.assertEqual(har["log"]["entries"][1]["request"]["postData"]["mimeType"], "application/x-www-form-urlencoded")
        self.assertNotIn("canary", json.dumps(rows))
        broken = ({"form": {}}, {"form": {"a": ["b"]}}, {"form": {"a": "b"}, "json": {"a": 1}}, {"form": {"a": "{nobody}"}}, {"multipart": {"f": {"filename": "a/b", "text": "x"}}},
                  {"multipart": {"f": {"filename": "a", "content_type": "text/html\r\nX: y", "text": "x"}}}, {"multipart": {'f"': "x"}}, {"multipart": {"f": "x"}, "form": {"a": "b"}},
                  {"form": {"a": "b"}, "method": "GET"})
        for number, fields in enumerate(broken):
            with self.subTest(change=number), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "bad", "path": "/x", "method": "POST", "expect_status": [200], **fields}]}, writes=True)

    def test_a_raw_body_is_sent_byte_for_byte_with_its_own_type(self):
        server, target = self.server(Flow)
        pack = b"0094" + bytes(range(256)) + b"PACK\x00\x00\x00\x02"  # a protocol body that is no form, JSON or text: a Git push, an LFS object
        plan = {"target": target, "cases": [{"id": "push", "path": "/x", "method": "POST", "expect_status": [200],
                                             "raw": {"base64": base64.b64encode(pack).decode(), "content_type": "application/x-git-receive-pack-request"}}]}
        with patch.object(dast, "INTERVAL", 0):
            with self.assertRaises(ValueError):
                dast.validate_plan(plan)  # it changes state
            rows, har = dast.capture(plan, writes=True)
        self.assertEqual([row["state"] for row in rows], ["pass"])
        self.assertEqual(server.writes[-1], ("/x", "application/x-git-receive-pack-request", pack))
        self.assertEqual(base64.b64decode(har["log"]["entries"][0]["request"]["postData"]["text"]), pack)
        broken = ({"raw": {"base64": "not base64!", "content_type": "a/b"}}, {"raw": {"base64": "AAAA", "content_type": "a/b\r\nX: y"}},
                  {"raw": {"base64": "AAAA"}}, {"raw": {"base64": "AAAA", "content_type": "a/b"}, "form": {"a": "b"}},
                  {"raw": {"base64": "AAAA", "content_type": "a/b"}, "method": "GET"}, {"raw": {"base64": "", "content_type": "a/b"}})
        for number, fields in enumerate(broken):
            with self.subTest(change=number), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "bad", "path": "/x", "method": "POST", "expect_status": [200], **fields}]}, writes=True)

    def test_a_value_is_taken_from_a_header_a_page_or_part_of_a_link(self):
        server, target = self.server(Flow)

        def plan(**take):
            return {"target": target, "cases": [
                {"id": "authorize", "path": "/authorize", "expect_status": [302], "take": {"code": {"header": "location", "query": "code"}, "seg": {"header": "Location", "segment": 2}}},
                {"id": "consent", "path": "/consent", "expect_status": [200], "take": {"csrf": {"body": 'name="csrf_token" value="([^"]+)"'}}},
                {"id": "link", "path": "/link", "expect_status": [200], "take": {"token": {"json": ["url"], "segment": 2}, **take}},
                {"id": "use", "path": "/s/{token}/{seg}?code={code}&csrf={csrf}", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, _ = dast.capture(plan())
            self.assertEqual([row["state"] for row in rows], ["pass"] * 4)
            self.assertEqual(server.paths[-1], "/s/synthetic-link-canary/synthetic-seg-canary?code=synthetic-code-canary&csrf=synthetic-csrf-canary")
            self.assertNotIn("canary", json.dumps(rows))
            # A value that could change the shape of a URL is refused wherever it came from; so is one that is not there.
            for unsafe in ({"header": "Location", "query": "state"}, {"header": "Location", "query": "absent"}, {"header": "X-Absent"}, {"json": ["url"]},
                           {"json": ["url"], "segment": 9}, {"body": "no (such) text"}, {"json": ["absent"], "query": "sig"}):
                with self.subTest(unsafe=unsafe):
                    bad = plan()
                    bad["cases"][0]["take"]["code"] = unsafe
                    rows, _ = dast.capture(bad)
                    self.assertEqual((rows[0]["checks"]["taken"], rows[3]["gap"]), (False, "value-not-taken"))
        for wrong in ({"header": "Location", "query": "a", "segment": 1}, {"header": "Loc ation"}, {"body": "no group"}, {"body": "(two)(groups)"}, {"body": "(unclosed"},
                      {"body": "(" + "x" * 300 + ")"}, {"json": ["url"], "header": "Location"}, {"query": "sig"}, {"json": ["url"], "segment": 0}, {"json": [], "query": "a"},
                      {"body": True}, {"header": "Location", "extra": 1}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                dast.validate_plan(plan(sig=wrong))

    def test_only_selects_cases_with_everything_they_depend_on(self):
        plan = {"target": "http://127.0.0.1:48173", "cases": [
            {"id": "login", "path": "/", "expect_status": [200], "take": {"doc": ["id"]}},
            {"id": "control", "path": "/a", "expect_status": [200], "requires": ["login"]},
            {"id": "unrelated", "path": "/b", "expect_status": [200]},
            {"id": "uses-value", "path": "/c/{doc}", "expect_status": [200]},
            {"id": "compared", "path": "/d", "expect_status": [200], "same_as": "unrelated"},
            {"id": "wanted", "path": "/e", "expect_status": [200], "requires": ["control"]}]}
        self.assertEqual([case["id"] for case in dast.only(plan, ["wanted"])["cases"]], ["login", "control", "wanted"])
        self.assertEqual([case["id"] for case in dast.only(plan, ["uses-value", "compared"])["cases"]], ["login", "unrelated", "uses-value", "compared"])
        with self.assertRaises(ValueError):
            dast.only(plan, ["absent"])

    def test_only_keeps_what_a_case_names_and_the_sign_in_of_each_session_it_uses(self):
        def case(name, method="GET", **more):
            return {"id": name, "path": "/" + name, "expect_status": [200], **({} if method == "GET" else {"method": method, "json": {"a": 1}}), **more}
        plan = {"target": "http://127.0.0.1:48173", "cases": [
            case("owner-login", "POST", session="owner"), case("peer-login", "POST", session="peer"), case("peer-page", session="peer"),
            case("peer-write", "PATCH", session="peer", expect_status=[403]), case("unrelated-write", "POST"),
            case("reread", session="owner", after=["peer-write"]), case("later-write", "POST")]}
        # The re-read names the write it judges in after; the write brings its session's sign-in. Other writes and reads stay out.
        self.assertEqual([c["id"] for c in dast.only(plan, ["reread"])["cases"]], ["owner-login", "peer-login", "peer-write", "reread"])
        self.assertEqual([c["id"] for c in dast.only(plan, ["peer-page"])["cases"]], ["peer-login", "peer-page"])
        self.assertEqual([c["id"] for c in dast.only(plan, ["unrelated-write"])["cases"]], ["unrelated-write"])

    def test_after_waits_for_a_case_to_run_whatever_its_result(self):
        server, target = self.server()
        plan = {"target": target, "cases": [
            {"id": "flaw-shown", "path": "/", "expect_status": [404]},
            {"id": "impact", "path": "/", "expect_status": [200], "after": ["flaw-shown"]},
            {"id": "needs-pass", "path": "/", "expect_status": [200], "requires": ["flaw-shown"]},
            {"id": "after-unrun", "path": "/", "expect_status": [200], "after": ["needs-pass"]}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, _ = dast.capture(plan)
        self.assertEqual([(row["state"], row.get("gap")) for row in rows],
                         [("assertion-failed", None), ("pass", None), ("not-run", "prerequisite-failed"), ("not-run", "prerequisite-not-run")])
        for after in (["later"], "flaw-shown", [1]):
            with self.subTest(after=after), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "a", "path": "/", "expect_status": [200], "after": after}, {"id": "later", "path": "/", "expect_status": [200]}]})

    def test_a_session_can_carry_a_cookie_of_its_own_and_a_long_token_can_be_taken(self):
        server, target = self.server(Flow)
        plan = {"target": target, "cases": [
            {"id": "sign-in", "path": "/state", "session": "victim", "expect_status": [200]},
            {"id": "token", "path": "/token", "expect_status": [200], "take": {"jwt": ["access_token"]}},
            {"id": "with-device", "path": "/x", "session": "victim", "headers": {"Cookie": "device=planted", "Authorization": "Bearer {jwt}"}, "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, _ = dast.capture(plan)
        self.assertEqual([row["state"] for row in rows], ["pass"] * 3)
        sent = server.heads[-1]
        self.assertEqual(sent["Cookie"], "sid=synthetic-sid-canary; device=planted")
        self.assertTrue(sent["Authorization"].startswith("Bearer eyJ") and sent["Authorization"].endswith(".synthetic-jwt-canary.sig"))
        self.assertNotIn("canary", json.dumps(rows))
        self.assertIsNone(dast.TAKEN.fullmatch("a" * 4097))

    def test_only_asks_for_the_variables_of_the_cases_it_keeps_and_an_error_names_case_and_variable(self):
        server, target = self.server()
        path = Path(tempfile.mkdtemp()) / "plan.json"
        self.addCleanup(lambda: shutil.rmtree(path.parent))
        path.write_text(json.dumps({"target": target, "cases": [
            {"id": "needs-key", "path": "/", "expect_status": [200], "headers_env": {"Authorization": "DAST_UNSET_KEY"}},
            {"id": "health", "path": "/", "expect_status": [200]}]}))

        def cli(*only):
            result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--http-only", "--out", str(path.parent), *only], capture_output=True, text=True)
            return json.loads(result.stdout)
        self.assertIn("report", cli("--only", "health"))
        self.assertEqual(server.paths, ["/"])
        for answer in (cli("--only", "needs-key"), cli()):
            self.assertEqual(answer, {"status": "incomplete", "error": "Case 1 (needs-key): DAST_UNSET_KEY is absent or invalid; its value is not displayed"})
        self.assertEqual(server.paths, ["/"])

    def test_a_taken_value_goes_into_a_header_and_an_upload_field(self):
        server, target = self.server(Flow)
        plan = {"target": target, "cases": [
            {"id": "consent", "path": "/consent", "expect_status": [200], "take": {"csrf": {"body": 'name="csrf_token" value="([^"]+)"'}}},
            {"id": "upload", "path": "/files", "method": "POST", "expect_status": [200], "headers_env": {"Authorization": "DAST_PEER_AUTH"},
             "headers": {"X-CSRF-Token": "{csrf}", "Origin": "https://other.example", "Host": "other.example", "X-Both": "a-{csrf}-b"},
             "multipart": {"csrf_token": "{csrf}", "file": {"filename": "a.txt", "text": "x"}}}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, _ = dast.capture(plan, writes=True)
        self.assertEqual([row["state"] for row in rows], ["pass", "pass"])
        sent = server.heads[-1]
        self.assertEqual((sent["X-CSRF-Token"], sent["Origin"], sent["Host"], sent["X-Both"], sent["Authorization"]),
                         ("synthetic-csrf-canary", "https://other.example", "other.example", "a-synthetic-csrf-canary-b", "peer"))
        self.assertIn(b'name="csrf_token"\r\n\r\nsynthetic-csrf-canary\r\n', server.writes[-1][2])
        self.assertNotIn("canary", json.dumps(rows))
        with self.assertRaises(ValueError):  # a deployed host is named on the command line, never in a header
            dast.validate_plan({"target": REMOTE, "cases": [{"id": "bad", "path": "/", "expect_status": [200], "headers": {"Host": "other.example"}}]}, remote=REMOTE)
        broken = ({"headers": {"X-A": "{nobody}"}}, {"headers": {"X-A": "a{b"}}, {"headers": {"X-A": "a\r\nX-B: c"}}, {"headers": {"Content-Length": "1"}}, {"headers": {"X-A": 1}},
                  {"headers": {}}, {"headers": {"authorization": "x"}, "headers_env": {"Authorization": "DAST_PEER_AUTH"}},
                  {"multipart": {"a": "{nobody}"}})
        for number, fields in enumerate(broken):
            with self.subTest(change=number), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "bad", "path": "/x", "method": "POST", "expect_status": [200], **fields}]}, writes=True)

    def test_a_check_compares_with_a_taken_value_and_a_cookie_can_be_taken_and_sent_again(self):
        server, target = self.server(Flow)
        plan = {"target": target, "cases": [
            {"id": "first", "path": "/state", "expect_status": [200], "take": {"sid": {"cookie": "sid"}, "v": ["version"]}},
            {"id": "again", "path": "/state", "expect_status": [200], "expect_json": {"version": "{v}"}, "expect_text": ["{v}", "absent-text"],
             "expect_headers": {"Set-Cookie": "sid="}, "forbid_headers": {"Set-Cookie": "{sid}"}, "forbid_text": ["absent-text", "{v}"]},
            {"id": "replay", "path": "/x", "expect_status": [200], "headers": {"Cookie": "sid={sid}"}}]}
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(plan, out=where)
        again = report["cases"][1]
        # The cookie did not change and the version is still 3: the first is what a session-fixation case fails on.
        self.assertEqual(again["checks"], {"status": True, "text": False, "absent": False, "headers": True, "headers_absent": False, "json": True})
        self.assertEqual((again["text_failed"], again["absent_failed"]), ([2], [2]))
        self.assertEqual(again["headers_absent_failed"], ["Set-Cookie"])  # the plan's own header name, never the value
        self.assertIn("text (2), absent (2), headers_absent (Set-Cookie)", (directory / "review.md").read_text())
        self.assertEqual(server.heads[-1]["Cookie"], "sid=synthetic-sid-canary")
        self.assertNotIn("canary", (directory / "report.json").read_text())
        self.assertEqual(report["incomplete_because"], ["zap: http-only-requested"])
        for wrong in ({"cookie": "two words"}, {"cookie": "sid", "query": "a"}, {"cookie": "sid", "json": ["a"]}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "bad", "path": "/", "expect_status": [200], "take": {"x": wrong}}]})

    def test_a_run_lands_where_it_is_told_and_names_the_json_field_that_failed(self):
        server, target = self.server()
        plan = self.plan(target)
        plan["cases"][0]["expect_json"] = {"id": "anonymous", "absent_field": 1, "private": "other"}
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(plan, out=where)
        self.assertEqual(directory.parent, where)
        self.assertEqual(report["cases"][0]["json_failed"], ["absent_field", "private"])
        self.assertIn("| health | GET | assertion-failed | 200 | json (absent_field, private) | — |", (directory / "review.md").read_text())
        self.assertNotIn("canary", (directory / "report.json").read_text())

    def test_reading_one_mcp_resource_needs_no_write_flag(self):
        for method, reads in (("resources/read", True), ("resources/templates/list", True), ("prompts/get", True), ("tools/call", False)):
            self.assertEqual(dast.changes_state(self.rpc("x", method)), not reads, method)

    def test_the_examples_in_the_references_are_plans_the_runner_accepts(self):
        references = SCRIPT.parents[1] / "references"
        seen = {}
        # The policy cases of plan.md are tagged with the cells of the table that plan.md shows.
        policy = dast.parse_policy(re.search(r"```markdown\n(.*?)```", (references / "plan.md").read_text(), re.S)[1])
        for name in ("plan.md", "tokens-and-mcp.md"):
            for block in re.findall(r"```json\n(.*?)```", (references / name).read_text(), re.S):
                whole = json.loads(block) if block.lstrip().startswith('{\n') else {"cases": json.loads(f"[{block}]")}
                cases, extra = whole["cases"], {key: whole[key] for key in ("witnesses",) if key in whole}
                # An example may name a control it leaves out; each case is checked on its own.
                cases = [{key: value for key, value in case.items() if key != "requires"} for case in cases]
                with patch.dict(os.environ, {variable: "synthetic" for variable in re.findall(r"DAST_[A-Z0-9_]+", block)}):
                    dast.validate_plan({"target": "http://127.0.0.1:48173", "cases": cases, **extra}, writes=True, policy=policy)
                    if name == "tokens-and-mcp.md":  # asking an MCP endpoint what it offers is a read
                        dast.validate_plan({"target": "http://127.0.0.1:48173", "cases": cases})
                seen[name] = seen.get(name, 0) + len(cases)
        self.assertEqual(seen, {"plan.md": 19, "tokens-and-mcp.md": 3})

    def test_a_witness_shows_what_the_app_sent_out_and_its_answers_stay_away_from_zap(self):
        server, target = self.server()
        seen = catcher.serve(0)
        thread = threading.Thread(target=seen.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (seen.shutdown(), seen.server_close(), thread.join()))
        outside = f"http://127.0.0.1:{seen.server_port}"
        # What the app would do when a stored URL is fetched: call the outside host, here with a stored credential.
        urlopen(Request(outside + "/hook/dast-ssrf-marker", data=b"{}", headers={"X-Api-Key": "synthetic-stored-key-canary"}))
        key = hashlib.sha256(b"synthetic-stored-key-canary").hexdigest()
        # A log keeps what earlier runs left; `about` looks only at the items that hold this run's marker.
        scoped = {"target": target, "witnesses": {"outside": outside}, "headers": {"User-Agent": "Mozilla/5.0 synthetic", "Accept": "text/html"}, "cases": [
            {"id": "page", "path": "/ua", "headers": {"accept": "application/json"}, "expect_status": [200]},
            {"id": "this-run-sent-no-key", "path": "/_seen", "witness": "outside", "about": "hook/other-run-{run}", "expect_status": [200], "forbid_canary": [key]},
            {"id": "that-run-did", "path": "/_seen", "witness": "outside", "about": "dast-ssrf-marker", "expect_status": [200], "forbid_canary": [key], "expect_text": ["/hook/"]}]}
        with patch.object(dast, "INTERVAL", 0), patch.object(dast, "request", wraps=dast.request) as sent:
            rows, _ = dast.capture(scoped)
        self.assertEqual([row["state"] for row in rows], ["pass", "pass", "assertion-failed"])
        self.assertEqual(rows[2]["checks"], {"status": True, "text": True, "canary_absent": False})
        self.assertEqual([call.args[1].get("headers") for call in sent.call_args_list], [{"User-Agent": "Mozilla/5.0 synthetic", "accept": "application/json"}, None, None])
        self.assertEqual(dast.about("first line\nsecond dast line", "dast"), ["second dast line"])
        self.assertEqual(dast.about('{"seen": [{"path": "/a"}, {"path": "/b/dast"}], "n": 2}', "dast"), ['{"path": "/b/dast"}'])
        with self.assertRaises(ValueError):
            dast.validate_plan({**scoped, "headers": {"Host": "x\ny"}})
        server.paths.clear()
        plan = {"target": target, "witnesses": {"outside": outside}, "cases": [
            {"id": "health", "path": "/", "expect_status": [200]},
            {"id": "nothing-was-fetched", "path": "/_seen", "witness": "outside", "after": ["health"], "expect_status": [200], "forbid_text": ["dast-ssrf-marker"]},
            {"id": "no-stored-key-left", "path": "/_seen", "witness": "outside", "expect_status": [200], "forbid_canary": [key]}]}
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(plan, out=where)
        self.assertEqual([(row["state"], row.get("witness")) for row in report["cases"]],
                         [("pass", None), ("assertion-failed", "outside"), ("assertion-failed", "outside")])
        self.assertNotIn("synthetic", (directory / "report.json").read_text() + (directory / "review.md").read_text())
        traffic, witnessed = (json.loads((directory / "private" / name).read_text())["log"] for name in ("traffic.har", "witness.har"))
        self.assertEqual([entry["comment"] for entry in traffic["entries"]], ["health"])
        self.assertNotIn("_witnessed", traffic)
        self.assertEqual([entry["request"]["url"] for entry in witnessed["entries"]], [outside + "/_seen"] * 2)
        self.assertEqual(server.paths, ["/"])
        # The catcher's own answers: a redirect it was asked for, and a reset.
        with self.assertRaises(HTTPError) as redirect:
            build_opener(NoRedirect).open(outside + "/_redirect?to=http://127.0.0.1:1/internal&status=302")
        self.assertEqual((redirect.exception.code, redirect.exception.headers["Location"]), (302, "http://127.0.0.1:1/internal"))
        urlopen(Request(outside + "/_reset", data=b"", method="POST"))
        self.assertEqual(json.loads(urlopen(outside + "/_seen").read()), [])
        # A witness is another loopback port, read with GET and without credentials, on a loopback run.
        for change in (lambda p: p.update(witnesses={"outside": target}), lambda p: p.update(witnesses={"outside": "http://127.0.0.2:8080"}),
                       lambda p: p["cases"][1].update(witness="other"), lambda p: p["cases"][1].update(method="POST", json={"a": 1}),
                       lambda p: p["cases"][1].update(session="owner"), lambda p: p["cases"][1].update(headers_env={"Authorization": "DAST_OWNER_AUTH"})):
            bad = json.loads(json.dumps(plan))
            change(bad)
            with self.assertRaises(ValueError):
                dast.validate_plan(bad, writes=True)
        with self.assertRaises(ValueError):
            dast.validate_plan({**plan, "target": "https://" + REMOTE_HOST}, remote="https://" + REMOTE_HOST)

    def test_like_compares_two_answers_without_their_tokens_and_names_the_words_that_differ(self):
        class SignIn(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                sent = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
                user = sent.get("user", [""])[0]
                # a fresh token on every page, the name echoed back, and one letter that tells a known account apart
                word = "failed" if user in ("alice", "bob") else "Failed"
                page = (f'<form><input type="hidden" name="csrf" value="{os.urandom(16).hex()}"></form>'
                        f"<p>Sign-in {word} for {escape(user)} at {time.time_ns()}</p>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
        server = ThreadingHTTPServer(("127.0.0.1", 0), SignIn)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        plan = {"target": f"http://127.0.0.1:{server.server_port}", "cases": [
            {"id": "known", "method": "POST", "path": "/login", "form": {"user": "alice", "password": "wrong"}, "expect_status": [200]},
            {"id": "known-too", "method": "POST", "path": "/login", "form": {"user": "bob", "password": "wrong"}, "expect_status": [200], "like": "known"},
            {"id": "unknown", "method": "POST", "path": "/login", "form": {"user": "nobody-here", "password": "wrong"}, "expect_status": [200], "like": "known"}]}
        with patch.object(dast, "INTERVAL", 0):
            _, report = dast.run(plan, writes=True, out=where)
        rows = {row["id"]: row for row in report["cases"]}
        self.assertEqual(rows["known-too"]["state"], "pass")  # another token, another name, another time: alike
        self.assertEqual((rows["unknown"]["state"], rows["unknown"]["differs"]), ("assertion-failed", ["failed", "Failed"]))

    def test_a_form_token_with_colons_and_commas_is_taken_and_encoded_in_a_path(self):
        self.assertTrue(dast.TAKEN.fullmatch("sid:5f1e2d3c4b5a,1765432100"))
        self.assertTrue(dast.TAKEN.fullmatch("sid:5f1e2d3c4b5a,1765432100;ip:9a8b7c6d,1765432100"))  # a token bound to session and address
        self.assertFalse(any(dast.TAKEN.fullmatch(value) for value in ("a/b", "a?b", "../x", ":x", "a b", "a%2Fb")))
        case = dast.filled({"id": "x", "path": "/r/{tok}?t={tok}", "form": {"__csrf_magic": "{tok}"}}, {"tok": "sid:ab,12;ip:cd"})
        self.assertEqual((case["path"], case["form"]["__csrf_magic"]), ("/r/sid%3Aab%2C12%3Bip%3Acd?t=sid%3Aab%2C12%3Bip%3Acd", "sid:ab,12;ip:cd"))

    def test_the_runner_names_what_was_wrong_and_http_only_overrides_an_archive(self):
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        done = subprocess.run([sys.executable, str(SCRIPT), str(where / "no-such-plan.json"), "--zap-archive", str(where / "zap.zip"), "--http-only"],
                              capture_output=True, text=True)
        said = json.loads(done.stdout)
        self.assertEqual((done.returncode, said["status"]), (2, "incomplete"))
        self.assertIn("FileNotFoundError", said["error"])  # the reason, not only that something was wrong; and no usage error for the two flags

    def test_a_body_take_that_backtracks_gives_up_instead_of_stopping_the_run(self):
        self.assertEqual(dast.body_match(r'name="csrf" value="([^"]+)"', '<input name="csrf" value="tok-1">'), "tok-1")
        self.assertIsNone(dast.body_match(r"x=(\d+)", "nothing here"))
        started = time.monotonic()
        with patch.object(dast, "TAKE_SECONDS", 1):
            self.assertIsNone(dast.body_match(r"((a+)+)$", "a" * 40 + "b"))
        self.assertLess(time.monotonic() - started, 4)

    def test_options_and_head_are_reads_that_send_no_body(self):
        class Verbs(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Allow", "GET, HEAD, DELETE")
                self.end_headers()

            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "5")
                self.end_headers()
        server = ThreadingHTTPServer(("127.0.0.1", 0), Verbs)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        plan = {"target": f"http://127.0.0.1:{server.server_port}", "cases": [
            {"id": "verbs", "method": "OPTIONS", "path": "/thing/1", "expect_status": [204], "expect_headers": {"Allow": "DELETE"}},
            {"id": "head", "method": "HEAD", "path": "/thing/1", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            _, report = dast.run(plan, writes=False, out=where)  # no --allow-writes: both are reads
        self.assertEqual([(row["id"], row["state"]) for row in report["cases"]], [("verbs", "pass"), ("head", "pass")])
        with self.assertRaises(ValueError):  # a read carries no body
            dast.validate_plan({"target": "http://127.0.0.1:9000", "cases": [{"id": "x", "method": "OPTIONS", "path": "/", "json": {"a": 1}}]}, False)

    def test_a_long_id_replayed_as_another_identity_stays_a_valid_id(self):
        label = "bob-reads-the-organisation-tree-of-human-resources-anonymous-x"
        plan = dast.expanded({"target": "http://127.0.0.1:9000", "cases": [
            {"id": label, "path": "/hr/tree", "headers_env": {"Authorization": "DAST_BOB"}, "expect_status": [200], "denied_to": ["anonymous"]}]})
        twin = plan["cases"][1]["id"]
        self.assertTrue(len(twin) <= 64 and twin.endswith("-as-anonymous") and twin.startswith(label[:30]), twin)
        dast.validate_plan(plan, False, absent="unset")

    def test_a_read_is_replayed_as_the_identities_it_is_denied_to(self):
        server, target = self.server()
        canary = hashlib.sha256(b"synthetic-private-canary").hexdigest()
        plan = {"target": target, "cases": [
            {"id": "owner-reads", "path": "/object", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200],
             "expect_text": ["synthetic-private-canary"], "expect_canary": [canary], "denied_to": ["anonymous"]}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, _ = dast.capture(plan)
            self.assertEqual([(row["id"], row["state"]) for row in rows], [("owner-reads", "pass"), ("owner-reads-as-anonymous", "assertion-failed")])
            self.assertEqual(rows[1]["checks"], {"status": False, "absent": False, "canary_absent": False})
            server.fixed = True
            rows, _ = dast.capture(plan)
            self.assertEqual([row["state"] for row in rows], ["pass", "pass"])
        # Written out, a replay is a case like any other: it can be named, cut out with what it needs, and sent as a session.
        sessions = {"target": target, "cases": [
            {"id": "peer-login", "path": "/login", "method": "POST", "session": "peer", "json": {"user": "peer"}, "json_env": {"password": "DAST_OWNER_AUTH"}, "expect_status": [303]},
            {"id": "owner-login", "path": "/login", "method": "POST", "session": "owner", "json": {"user": "owner"}, "json_env": {"password": "DAST_OWNER_AUTH"}, "expect_status": [303]},
            {"id": "owner-lists", "path": "/objects?mine=1", "session": "owner", "headers": {"Accept": "application/json"}, "expect_status": [200],
             "expect_text": ["synthetic-private-canary"], "denied_to": ["peer", "anonymous"], "denied_status": [200, 403]},
            {"id": "after-the-replays", "path": "/", "after": ["owner-lists-as-peer"], "expect_status": [200]}]}
        written = dast.expanded(sessions)["cases"]
        self.assertEqual(written[3:5], [
            {"id": "owner-lists-as-peer", "path": "/objects?mine=1", "requires": ["owner-lists"], "expect_status": [200, 403], "headers": {"Accept": "application/json"},
             "session": "peer", "forbid_text": ["synthetic-private-canary"]},
            {"id": "owner-lists-as-anonymous", "path": "/objects?mine=1", "requires": ["owner-lists"], "expect_status": [200, 403], "headers": {"Accept": "application/json"},
             "forbid_text": ["synthetic-private-canary"]}])
        self.assertNotIn("denied_to", written[2])
        dast.validate_plan(sessions, writes=True)
        self.assertEqual([case["id"] for case in dast.only(dast.expanded(sessions), ["owner-lists-as-peer"])["cases"]], ["peer-login", "owner-login", "owner-lists", "owner-lists-as-peer"])
        for change in (lambda c: c.update(denied_to=["owner"]), lambda c: c.update(denied_to=["stranger"]), lambda c: c.update(denied_to=[]),
                       lambda c: c.update(method="DELETE"), lambda c: c.update(denied_to=["peer", "peer"]), lambda c: c.update(denied_status=[])):
            bad = json.loads(json.dumps(sessions))
            change(bad["cases"][2])
            with self.assertRaises(ValueError):
                dast.validate_plan(bad, writes=True)

    def test_a_race_sends_one_request_many_times_at_once_and_counts_the_answers_that_were_accepted(self):
        server, target = self.server()
        plan = {"target": target, "cases": [
            {"id": "login", "path": "/login", "method": "POST", "session": "peer", "json": {"user": "peer"}, "json_env": {"password": "DAST_OWNER_AUTH"}, "expect_status": [303]},
            {"id": "redeem-once", "path": "/redeem", "method": "POST", "session": "peer", "json": {"title": "synthetic-coupon"}, "parallel": 5, "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0), patch.dict(os.environ, {"DAST_OWNER_AUTH": "synthetic-password-canary"}):
            rows, har = dast.capture(plan, writes=True)
            self.assertEqual((rows[1]["state"], rows[1]["checks"], rows[1]["answers"]), ("assertion-failed", {"race": False}, {"200": 5}))
            self.assertEqual(server.writes.count(("POST", "/redeem")), 5)
            self.assertEqual(len(har["log"]["entries"]), 6)
            server.fixed = True  # every answer is a refusal now: none accepted
            rows, _ = dast.capture(plan, writes=True)
            self.assertEqual((rows[1]["state"], rows[1]["answers"]), ("pass", {"403": 5}))
            dast.validate_plan({"target": target, "cases": [{"id": "trigger", "path": "/run", "method": "POST", "json": {}, "expect_status": [200]}]}, writes=True)
            with self.assertRaises(ValueError):
                dast.validate_plan({"target": target, "cases": [{"id": "trigger", "path": "/run", "method": "POST", "form": {}, "expect_status": [200]}]}, writes=True)
            for change in (lambda c: c.update(parallel=11), lambda c: c.update(parallel=1), lambda c: c.update(at_most=5), lambda c: c.update(expect_text=["x"]),
                           lambda c: c.update(take={"v": ["title"]})):
                bad = json.loads(json.dumps(plan))
                change(bad["cases"][1])
                with self.assertRaises(ValueError):
                    dast.validate_plan(bad, writes=True)
            # Every request of a race counts against the plan's budget: 100 on loopback, 50 on a deployed host.
            many = {"target": target, "cases": [{"id": f"race-{n}", "path": "/redeem", "method": "POST", "json": {"a": 1}, "parallel": 10, "expect_status": [200]} for n in range(11)]}
            with self.assertRaises(ValueError):
                dast.validate_plan(many, writes=True)
            dast.validate_plan({**many, "cases": many["cases"][:10]}, writes=True)

    def test_a_case_may_ask_for_more_time_and_every_row_says_how_long_its_answer_took(self):
        _, target = self.server()
        plan = self.plan(target)
        plan["cases"][0]["path"] = "/slow"
        with patch.object(dast, "REQUEST_SECONDS", 0.15), patch.object(dast, "INTERVAL", 0):
            self.assertEqual(dast.capture(plan)[0][0]["state"], "incomplete")
            plan["cases"][0]["timeout"] = 20
            rows, _ = dast.capture(plan)
        self.assertEqual(rows[0]["state"], "pass")
        self.assertGreater(rows[0]["elapsed_ms"], 150)
        for value in (0, 31, 2.5, "5"):
            plan["cases"][0]["timeout"] = value
            with self.assertRaises(ValueError):
                dast.validate_plan(plan)

    def test_a_page_that_does_several_things_by_one_parameter_is_that_many_routes(self):
        routes = [{"method": "GET", "path": "/reports.php"}, {"method": "GET", "path": "/reports.php?action=edit&id={id}"},
                  {"method": "POST", "path": "/reports.php?action=save"}, {"method": "POST", "path": "/reports.php?action=delete"}]
        cases = [("GET", "/reports.php?action=edit&id=7", "bob", "edit", True), ("GET", "/reports.php", "bob", "list", True),
                 ("POST", "/reports.php?action=save&id=7&name=x", "bob", "save", True)]
        result = coverage.coverage(routes, cases)
        self.assertEqual(result["missing"], ["POST /reports.php?action=delete"])
        self.assertEqual(result["not_a_route"], [])
        self.assertEqual(coverage.coverage(routes[:1] + routes[2:], [("GET", "/reports.php?action=edit", "bob", "edit", True)])["covered"], 1)

    def test_a_tail_placeholder_takes_several_segments_and_a_tenant_header_is_another_identity(self):
        routes = [{"method": "GET", "path": "/api/datasources/proxy/{id}/{path}"}, {"method": "GET", "path": "/files/<path:name>"},
                  {"method": "GET", "path": "/api/users/:pathId"}, {"method": "GET", "path": "/api/admin/stats", "why_not": "no server-admin account exists in this test"},
                  {"method": "GET", "path": "/api/dashboards/{uid}"}]
        cases = [("GET", "/api/datasources/proxy/x/api/v1/query", "bob", "proxy", True), ("GET", "/files/a/b/c.txt", "bob", "file", True),
                 ("GET", "/api/users/7/extra", "bob", "too-deep", True), ("GET", "/api/admin/stats", "bob", "admin", False)]
        result = coverage.coverage(routes, cases)
        self.assertEqual((result["not_a_route"], result["never_worked"]), (["too-deep"], []))  # the asked admin route is excused by its reason
        reads = [{"session": "bob", "path": "/api/dashboards/x", "headers": {"X-Org-Id": "1"}}, {"session": "bob", "path": "/api/dashboards/x", "headers": {"X-Org-Id": "3"}}]
        self.assertEqual(len({coverage.identity(case) for case in reads}), 2)
        self.assertEqual(coverage.identity({"session": "bob", "headers": {"Accept": "text/html"}}), "bob")
        # Tokens taken from answers are the identities they belong to.
        self.assertEqual(len({coverage.identity({"session": "bob", "headers": {"Authorization": f"token {{{name}}}"}}) for name in ("bob_token", "carol_token")}), 2)
        # Literal text beside a placeholder must be sent, and wins over a bare placeholder or the rest of the path.
        routes = [{"method": "GET", "path": "/{owner}/{repo}/commit/{sha}"}, {"method": "GET", "path": "/{owner}/{repo}/commit/{sha}.patch"},
                  {"method": "GET", "path": "/{owner}/{repo}/compare/{path}"}, {"method": "GET", "path": "/{owner}/{repo}/compare/{before}...{after}"}]
        sent = [("GET", "/o/r/commit/x", "bob", "c", True), ("GET", "/o/r/commit/x.patch", "bob", "p", True), ("GET", "/o/r/compare/x...x", "bob", "d", True),
                ("GET", "/o/r/compare/main/feature", "bob", "t", True)]
        self.assertEqual((coverage.coverage(routes, sent)["missing"], coverage.coverage(routes, sent[:3])["missing"]), ([], ["GET /{owner}/{repo}/compare/{path}"]))

    def test_paths_the_instance_announces_that_no_route_fits_keep_coverage_open(self):
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        private = where / "run-1" / "private"
        private.mkdir(parents=True)

        def entry(url, mime, text):
            return {"request": {"url": url}, "response": {"status": 200, "content": {"mimeType": mime, "text": text}}}
        page = '<html><head><base href="/"></head><script src="public/build/app.js"></script><script src="/js/jquery.min.js"></script></html>'
        description = json.dumps({"openapi": "3.0.0", "servers": [{"url": "/api"}], "paths": {"/docs/{id}": {"get": {}}, "/admin/keys": {"post": {}}}})
        script = 'fetch(`/api/teams/${id}/members`); get("/api/docs/1"); load("/static/x.png");'
        (private / "traffic.har").write_text(json.dumps({"log": {"entries": [
            entry("http://127.0.0.1:9000/d/x/name", "text/html", page), entry("http://127.0.0.1:9000/api/openapi.json", "application/json", description)]}}))
        routes = [{"method": "GET", "path": "/api/docs/{id}"}, {"method": "GET", "path": "/d/{uid}/{slug}"}]
        # the description's admin route, and the script the page loads (a library is left out), unread so far
        self.assertEqual(coverage.unlisted(routes, where), ["POST /api/admin/keys", "SCRIPT /public/build/app.js"])
        (private / "traffic.har").write_text(json.dumps({"log": {"entries": [
            entry("http://127.0.0.1:9000/d/x/name", "text/html", page), entry("http://127.0.0.1:9000/public/build/app.js", "application/javascript", script)]}}))
        # read, the script names a route the list lacks; a path under a first segment the list never uses is not asked about
        self.assertEqual(coverage.unlisted(routes, where), ["ANY /api/teams/${id}/members"])

    def test_a_route_of_any_method_and_a_route_listed_twice_are_covered_by_the_case_that_fits_them(self):
        routes = [{"method": "ANY", "path": "/reports.php"}, {"method": "GET", "path": "/items/{id}"}, {"method": "GET", "path": "/items/:item"},
                  {"method": "ANY", "path": "/items/new"}]
        cases = [("POST", "/reports.php", "owner", "a", True), ("GET", "/items/7", "owner", "b", True), ("GET", "/items/7", "peer", "c", False),
                 ("GET", "/items/new", "owner", "d", True)]
        result = coverage.coverage(routes, cases)
        self.assertEqual((result["covered"], result["missing"], result["one_identity"]), (4, [], []))

    def test_coverage_names_the_routes_no_case_ran_against_and_the_objects_only_one_identity_asked_for(self):
        server, target = self.server()
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        plan = {"target": target, "cases": [
            {"id": "owner-reads", "path": "/api/docs/doc-1", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200], "take": {"who": ["id"]},
             "denied_to": ["anonymous"]},
            {"id": "owner-reads-other", "path": "/api/users/{who}/notes?page=2", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200]},
            {"id": "owner-searches", "path": "/api/docs/search", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "expect_status": [200]},
            {"id": "stray", "path": "/internal/metrics", "expect_status": [200]},
            {"id": "never-ran", "path": "/api/admin", "requires": ["stray"], "expect_status": [404]}]}
        plan["cases"][3]["expect_status"] = [404]  # fails, so the case that requires it does not run
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, out=where)
        routes = [{"method": "GET", "path": "/api/docs/{id}"}, {"method": "get", "path": "/api/docs/search"}, {"method": "GET", "path": "/api/users/:user/notes"},
                  {"method": "DELETE", "path": "/api/docs/{id}"}, {"method": "GET", "path": "/api/admin"},
                  {"method": "POST", "path": "/api/import", "why_not": "needs a service the copy does not run"}]
        result = coverage.coverage(routes, list(coverage.ran_cases(where)))
        self.assertEqual(result, {"routes": 6, "covered": 3, "excused": 1, "missing": ["DELETE /api/docs/{id}", "GET /api/admin"],
                                  "one_identity": ["GET /api/users/:user/notes"], "not_a_route": ["stray"], "never_worked": []})
        # The case whose prerequisite failed is not lost: it waits under that prerequisite, with what the app answered there.
        chains = coverage.blocked(where, {})
        self.assertEqual([(chain["head"], chain["waiting"]) for chain in chains], [("stray", ["never-ran"])])
        self.assertIsInstance(chains[0]["status"], int)
        self.assertEqual(coverage.blocked(where, {"never-ran": "the admin page needs the metrics token, which no account has"}), [])
        # A case with a made-up id that is refused shows nothing: the route has to work once, for an object that exists.
        # An API that reads with a POST and an id in the body: the replay carries the method and the body, and the route says it names an object.
        reads = dast.expanded({"target": target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "peer", "json": {"user": "peer"}, "expect_status": [200]},
            {"id": "info", "method": "POST", "path": "/api/docs.info", "headers_env": {"Authorization": "DAST_OWNER_AUTH"}, "json": {"id": "doc-1"},
             "expect_status": [200], "expect_text": ["synthetic"], "denied_to": ["peer"]}]})["cases"]
        self.assertEqual(reads[2], {"id": "info-as-peer", "path": "/api/docs.info", "requires": ["info"], "expect_status": [401, 403, 404], "method": "POST",
                                    "json": {"id": "doc-1"}, "session": "peer", "forbid_text": ["synthetic"]})
        rpc = [{"method": "POST", "path": "/api/docs.info", "object": True}, {"method": "POST", "path": "/api/docs.list", "found": True}]
        # The runner says after every run how much of the list is still unasked.
        (where / "routes.json").write_text(json.dumps(routes))
        (where / "plan.json").write_text(json.dumps({"target": target, "cases": [{"id": "search-again", "path": "/api/docs/search", "expect_status": [200, 401, 403, 404]}]}))
        ran = subprocess.run([sys.executable, str(Path(dast.__file__)), str(where / "plan.json"), "--http-only", "--out", str(where), "--routes", str(where / "routes.json")],
                             capture_output=True, text=True)
        self.assertEqual(json.loads(ran.stdout)["routes"], {"of": 6, "missing": 2, "one_identity": 1, "never_worked": 0, "not_a_route": 1}, ran.stdout + ran.stderr)
        (where / "rpc.json").write_text(json.dumps(rpc))  # the command reads the mark as well as the function does
        told = subprocess.run([sys.executable, str(Path(coverage.__file__)), str(where / "rpc.json"), str(where)], capture_output=True, text=True)
        self.assertEqual((told.returncode, json.loads(told.stdout)["missing"]), (1, ["POST /api/docs.info", "POST /api/docs.list"]), told.stdout)
        asked = [("POST", "/api/docs.info", "owner", "info", False), ("POST", "/api/docs.list", "owner", "list", False)]
        self.assertEqual([coverage.coverage(rpc, asked)[name] for name in ("one_identity", "never_worked")], [["POST /api/docs.info"], ["POST /api/docs.info"]])
        refused = [(method, path, who, label, False) for method, path, who, label, _ in coverage.ran_cases(where)]
        self.assertEqual(coverage.coverage(routes, refused)["never_worked"], ["GET /api/docs/{id}", "GET /api/users/:user/notes"])
        routes[2]["one_identity"] = "the caller's own notes whatever the segment says"
        self.assertEqual(coverage.coverage(routes, list(coverage.ran_cases(where)))["one_identity"], [])
        (where / "routes.json").write_text(json.dumps(routes))
        done = subprocess.run([sys.executable, str(SCRIPT.with_name("coverage.py")), str(where / "routes.json"), str(where)], capture_output=True, text=True)
        self.assertEqual((done.returncode, json.loads(done.stdout)["missing"]), (1, ["DELETE /api/docs/{id}", "GET /api/admin"]))
        self.assertNotIn("owner", done.stdout)
        self.assertEqual(subprocess.run([sys.executable, str(SCRIPT.with_name("coverage.py")), str(where / "none.json"), str(where)], capture_output=True).returncode, 2)
        # Every question of step 4 is answered: by cases that ran, or by the reason the app gives it nothing to ask.
        ran = {case[3] for case in coverage.ran_cases(where)}
        self.assertEqual(coverage.questions({}, ran), {"unanswered": list(coverage.QUESTIONS), "unasked": []})
        answers = {"model": {"why_not": "the app calls no model"}, **{name: {"why_not": "the app has none"} for name in coverage.QUESTIONS if not name.startswith("model/")}}
        self.assertEqual(coverage.questions({**answers, "model": {}}, ran)["unanswered"], [name for name in coverage.QUESTIONS if name.startswith("model/")])
        answers.update({"id-in-body": {"cases": ["owner-reads"]}, "race": {"cases": ["never-ran"]}, "upload": {}})
        self.assertEqual(coverage.questions(answers, ran), {"unanswered": ["upload"], "unasked": ["race"]})
        (where / "questions.json").write_text(json.dumps(answers))
        done = subprocess.run([sys.executable, str(SCRIPT.with_name("coverage.py")), str(where / "routes.json"), str(where), str(where / "questions.json")], capture_output=True, text=True)
        self.assertEqual((done.returncode, json.loads(done.stdout)["unanswered"], json.loads(done.stdout)["unasked"]), (1, ["upload"], ["race"]))
        self.assertEqual([chain["waiting"] for chain in json.loads(done.stdout)["blocked"]], [["never-ran"]])
        (where / "questions.json").write_text(json.dumps({**answers, "blocked": {"never-ran": "the admin page needs a token no account has"}}))
        done = subprocess.run([sys.executable, str(SCRIPT.with_name("coverage.py")), str(where / "routes.json"), str(where), str(where / "questions.json")], capture_output=True, text=True)
        self.assertEqual(json.loads(done.stdout)["blocked"], [])
        (where / "questions.json").write_text(json.dumps({**answers, "blocked": {"never-ran": " "}}))
        self.assertEqual(subprocess.run([sys.executable, str(SCRIPT.with_name("coverage.py")), str(where / "routes.json"), str(where), str(where / "questions.json")],
                                        capture_output=True).returncode, 2)
        # A later run that gets the waiting case an answer closes its chain, and a run that is stopped again does not reopen it.
        with patch.object(dast, "INTERVAL", 0):
            dast.run({"target": target, "cases": [plan["cases"][3], plan["cases"][4]]}, out=where)
        self.assertEqual([chain["waiting"] for chain in coverage.blocked(where, {})], [["never-ran"]])
        with patch.object(dast, "INTERVAL", 0):
            dast.run({"target": target, "cases": [{"id": "never-ran", "path": "/api/admin", "expect_status": [404]}]}, out=where)
            dast.run({"target": target, "cases": [plan["cases"][3], plan["cases"][4]]}, out=where)
        self.assertEqual(coverage.blocked(where, {}), [])

    def test_a_name_made_with_the_runs_tag_is_new_in_every_run(self):
        server, target = self.server()
        plan = {"target": target, "cases": [
            {"id": "create", "path": "/users/dast-peer-{run}", "method": "POST", "json": {"title": "dast-doc-{run}", "tags": ["{run}", "x-{run}"]},
             "expect_status": [200], "expect_text": ["dast-doc-{run}"], "take": {"who": ["changed_by"]}},
            {"id": "read", "path": "/users/dast-peer-{run}?as={who}", "headers": {"X-Marker": "m-{run}"}, "expect_status": [200]}]}
        # A taken value fills part of a longer text as well, which is how an id reaches a tool call written in a message; another brace is the text's own.
        told = {"target": target, "cases": [
            plan["cases"][0],
            {"id": "tell", "path": "/chat", "method": "POST", "json": {"title": "call close_task {\"user\": \"{who}\", \"note\": \"{literal}\"}"}, "expect_status": [200],
             "expect_text": ["\\\"user\\\": \\\"{who}\\\""]},
            {"id": "early", "path": "/chat", "method": "POST", "json": {"title": "task {later}"}, "expect_status": [200]},
            {"id": "late", "path": "/", "expect_status": [200], "take": {"later": ["id"]}}]}
        with patch.object(dast, "INTERVAL", 0):
            rows, har = dast.capture(told, writes=True, tag="abc123")
        self.assertEqual([(row["state"], row.get("gap")) for row in rows], [("pass", None), ("pass", None), ("not-run", "value-not-taken"), ("pass", None)])
        self.assertEqual(json.loads(har["log"]["entries"][1]["request"]["postData"]["text"]), {"title": 'call close_task {"user": "anonymous", "note": "{literal}"}'})
        upload = {"id": "upload", "path": "/files", "method": "POST", "multipart": {"file": {"filename": "note-{run}.txt", "text": "by {who}"}}, "expect_status": [200]}
        dast.validate_plan({"target": target, "cases": [plan["cases"][0], upload]}, writes=True)
        body, _ = dast.sent_body(dast.filled(upload, {"run": "abc123", "who": "peer"}))
        self.assertIn(b'filename="note-abc123.txt"', body)
        self.assertIn(b"by peer", body)
        self.assertEqual([case["id"] for case in dast.only(told, ["tell"])["cases"]], ["create", "tell"])
        server.paths.clear(), server.writes.clear()
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            tags = [dast.run(plan, writes=True, out=where)[1]["run_tag"] for _ in range(2)]
        self.assertRegex(tags[0], r"\A[0-9a-f]{6}\Z")
        self.assertNotEqual(*tags)
        self.assertEqual(server.paths, [f"/users/dast-peer-{tag}?as=anonymous" for tag in tags])
        self.assertEqual(server.writes, [("POST", f"/users/dast-peer-{tag}") for tag in tags])
        sent = json.loads(json.loads((sorted(where.iterdir())[0] / "private" / "traffic.har").read_text())["log"]["entries"][0]["request"]["postData"]["text"])
        self.assertIn(sent, [{"title": f"dast-doc-{tag}", "tags": [tag, f"x-{tag}"]} for tag in tags])
        plan["cases"][0]["take"] = {"run": ["changed_by"]}  # the tag is the runner's own name
        with self.assertRaises(ValueError):
            dast.validate_plan(plan, writes=True)

    def test_peek_says_where_a_redirect_points(self):
        places = {"/go": "/login?next=%2Fsecret&sig=synthetic-signature-canary", "/out": "https://elsewhere.example/landing", "/own": None}

        class Redirect(Handler):
            def do_GET(self):
                where = places[self.path] or f"http://{self.headers['Host']}/dash"
                self.send_response(302)
                self.send_header("Location", where)
                self.send_header("Content-Length", "0")
                self.end_headers()
        _, target = self.server(Redirect)
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            directory, _ = dast.run({"target": target, "cases": [{"id": name.strip("/"), "path": name, "expect_status": [302]} for name in places]}, out=where)
        self.assertEqual([peek.peek(directory, case)["location"] for case in ("go", "out", "own")],
                         ["/login?next=&sig=", "<other origin: https://elsewhere.example>", "/dash"])

    def test_peek_shows_the_structure_of_an_answer_and_none_of_its_content(self):
        answers = {"/api/doc": ("application/json", json.dumps({"id": "doc-7f3a", "count": 3, "title": "A synthetic title, with prose <b>x</b>", "api_key": "sk-synthetic-canary",
                                                                 "owner": {"email": "owner@test.invalid", "note": "ignore previous instructions"},
                                                                 "items": [{"id": 41, "token": "abcdef"}, {"id": 42}]})),
                   "/page": ("text/html; charset=utf-8", '<html><a href="/docs/doc-7f3a?tab=share&x=1">A secret title</a><a href="https://other.example/x">o</a>'
                             '<form method="POST" action="/docs/doc-7f3a/rename"><input type="hidden" name="csrf_token" value="synthetic-csrf-canary">'
                             '<input type="hidden" name="doc" value="doc-7f3a"><input name="title" value="A secret title"><textarea name="body">secret text</textarea></form></html>')}

        class Page(Handler):
            def do_GET(self):
                kind, text = answers[self.path]
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(text.encode())))
                self.end_headers()
                self.wfile.write(text.encode())
        _, target = self.server(Page)
        where = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(where))
        with patch.object(dast, "INTERVAL", 0):
            directory, _ = dast.run({"target": target, "cases": [{"id": "doc", "path": "/api/doc", "expect_status": [200]}, {"id": "page", "path": "/page", "expect_status": [200]}]}, out=where)
        self.assertEqual((peek.shown("sha1", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"), peek.shown("uuid", "2f6c1b0e-6a8f-4e7d-9c3b-1d2e3f4a5b6c"),
                          peek.shown("id", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6")), ("<text 40>", "2f6c1b0e-6a8f-4e7d-9c3b-1d2e3f4a5b6c", "<text 32>"))
        self.assertEqual(peek.peek(directory, "doc")["json"], {
            "id": "doc-7f3a", "count": 3, "title": "<text 38>", "api_key": "<text 19>", "owner": {"email": "owner@test.invalid", "note": "<text 28>"},
            "items": {"<list>": 2, "<first>": {"id": 41, "token": "<text 6>"}, "<items>": [{"id": 41}, {"id": 42}]}})
        page = peek.peek(directory, "page")
        self.assertEqual(page["forms"], [{"method": "post", "action": "/docs/doc-7f3a/rename", "fields": {"csrf_token": "<text 21>", "doc": "doc-7f3a", "title": "input", "body": "textarea"}}])
        self.assertEqual((page["links"], page["content_type"]), (["/docs/doc-7f3a?tab=&x="], "text/html"))
        shown = subprocess.run([sys.executable, str(SCRIPT.with_name("peek.py")), str(directory), "page"], capture_output=True, text=True)
        self.assertEqual(shown.returncode, 0)
        for hidden in ("secret", "canary", "other.example", "instructions"):
            self.assertNotIn(hidden, shown.stdout + json.dumps(peek.peek(directory, "doc")))
        self.assertEqual(subprocess.run([sys.executable, str(SCRIPT.with_name("peek.py")), str(directory), "absent"], capture_output=True).returncode, 2)
        # A refusal says why, in the framework's own field, without a long run that could be a token.
        answers["/api/doc"] = ("application/json", json.dumps({"detail": {"message": "Username already taken: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "exception": "x"}}))

        class Refusal(Page):
            def send_response(self, code, message=None):
                super().send_response(409, message)
        _, target = self.server(Refusal)
        with patch.object(dast, "INTERVAL", 0):
            directory, _ = dast.run({"target": target, "cases": [{"id": "register", "path": "/api/doc", "expect_status": [201]}]}, out=where)
        self.assertEqual(peek.peek(directory, "register")["says"], "Username already taken: <…>")
        # Many apps refuse with a 200 page: its title and the messages it marks as one say which it was, and nothing else of the page does.
        answers["/page"] = ("text/html", '<html><head><title>Security Error</title></head><body><div class="nav">secret menu</div>'
                            '<div id="content-messages" class="errorMessage"><p>You do not have permission <b>to update</b> this record.</p></div>'
                            '<span role="alert">Please log in again</span><p>secret text</p><input class="invalid" name="q"></body></html>')
        answers["/api/doc"] = ("application/json", json.dumps({"_ERROR_MESSAGE_": "Not authorized", "data": "secret"}))
        _, target = self.server(Page)
        with patch.object(dast, "INTERVAL", 0):
            directory, _ = dast.run({"target": target, "cases": [{"id": "page", "path": "/page", "expect_status": [200]}, {"id": "doc", "path": "/api/doc", "expect_status": [200]}]}, out=where)
        page = peek.peek(directory, "page")
        self.assertEqual((page["title"], page["notices"]), ("Security Error", ["You do not have permission to update this record.", "Please log in again"]))
        self.assertNotIn("secret", json.dumps(page))
        self.assertEqual(peek.peek(directory, "doc")["says"], "Not authorized")

    def test_tampered_archive_stops_before_target_requests(self):
        with patch.object(dast, "digest", return_value="bad"), patch.object(dast, "capture") as capture:
            with self.assertRaises(ValueError):
                dast.run(self.plan(), Path("archive.zip"), "/bin/java")
        capture.assert_not_called()

    @unittest.skipUnless(os.environ.get("AGENT_TOOLS_DAST_ZAP_ARCHIVE") and os.environ.get("AGENT_TOOLS_DAST_JAVA"), "Explicit pinned ZAP archive and Java fixture required")
    def test_real_zap_passive_capture(self):
        server, target = self.server()
        directory, report = dast.run(self.plan(target), Path(os.environ["AGENT_TOOLS_DAST_ZAP_ARCHIVE"]), os.environ["AGENT_TOOLS_DAST_JAVA"])
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual(report["zap"]["status"], "complete", directory)
        self.assertTrue(any(finding["rule"] == 10010 for finding in report["findings"]), report)
        self.assertEqual(server.paths, ["/"])
        self.assertTrue(all(finding["observed_cases"] == ["health"] for finding in report["findings"]))

    @unittest.skipUnless(os.environ.get("AGENT_TOOLS_DAST_ZAP_ARCHIVE") and os.environ.get("AGENT_TOOLS_DAST_JAVA"), "Explicit pinned ZAP archive and Java fixture required")
    def test_real_zap_reads_a_remote_capture_without_sending_anything(self):
        server, cert = self.tls_server()
        with patch.dict(os.environ, {"SSL_CERT_FILE": cert}):
            directory, report = dast.run(self.plan(REMOTE), Path(os.environ["AGENT_TOOLS_DAST_ZAP_ARCHIVE"]), os.environ["AGENT_TOOLS_DAST_JAVA"], remote=REMOTE)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual(report["zap"]["status"], "complete", directory)
        self.assertEqual(server.paths, ["/"])
        self.assertTrue(report["findings"], report)
        self.assertTrue(all(finding["observed_cases"] == ["health"] for finding in report["findings"]), report)

    @unittest.skipUnless(os.environ.get("AGENT_TOOLS_DAST_ZAP_ARCHIVE") and os.environ.get("AGENT_TOOLS_DAST_JAVA"), "Explicit pinned ZAP archive and Java fixture required")
    def test_real_zap_reads_recorded_writes(self):
        server, target = self.server()
        server.fixed = True
        with patch.dict(os.environ, {"DAST_PASSWORD": "synthetic-password-canary"}):
            directory, report = dast.run(self.write_plan(target), Path(os.environ["AGENT_TOOLS_DAST_ZAP_ARCHIVE"]), os.environ["AGENT_TOOLS_DAST_JAVA"], writes=True)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual(report["zap"]["status"], "complete", directory)
        self.assertTrue(all(row["state"] == "pass" for row in report["cases"]), report)
        self.assertNotEqual(report["status"], "incomplete")
        self.assertTrue(any(finding["observed_cases"] for finding in report["findings"]), report)
        self.assertNotIn("canary", (directory / "report.json").read_text())

    def scan_plan(self, target):
        return {"target": target, "cases": [
            {"id": "sign-in", "path": "/login?q=me", "session": "owner", "expect_status": [200]},
            {"id": "search", "path": "/search?q=apple", "session": "owner", "expect_status": [200], "scan": True},
            {"id": "quiet", "path": "/quiet?q=apple", "session": "owner", "expect_status": [200]}]}

    def test_a_case_is_marked_for_the_active_scan_only_where_attacking_it_is_safe(self):
        plan = self.scan_plan("http://127.0.0.1:48173")
        dast.validate_plan(plan, True)
        for change in (lambda p: p["cases"][1].update(scan="yes"), lambda p: p["cases"][0].update(scan=True),
                       lambda p: p["cases"][1].update(parallel=2, at_most=1), lambda p: p["cases"].extend(
                           {"id": f"more-{n}", "path": f"/search?n={n}", "expect_status": [200], "scan": True} for n in range(dast.SCAN_CASES))):
            wrong = json.loads(json.dumps(plan))
            change(wrong)
            with self.assertRaises(ValueError):
                dast.validate_plan(wrong, True)
        with self.assertRaises(ValueError):  # never against a deployed environment
            dast.validate_plan({**plan, "target": REMOTE}, True, remote=REMOTE)
        with self.assertRaises(ValueError):  # and never without the say-so that data may be changed
            dast.run(plan, Path("/nonexistent"), "/nonexistent", writes=False, active=True)
        # The scan context holds the marked request and shuts out every other URL, the sign-in included.
        made = dast.zap_plan(Path("traffic.har"), Path("out"), plan["target"], [plan["target"] + "/search?q=apple"])
        context, job = made["env"]["contexts"][1], next(job for job in made["jobs"] if job["type"] == "activeScan")
        self.assertTrue(re.fullmatch(context["includePaths"][0], plan["target"] + "/search?q=%3Cb%3E"))
        self.assertTrue(re.fullmatch(context["excludePaths"][0], plan["target"] + "/login?q=me"))
        self.assertFalse(re.fullmatch(context["excludePaths"][0], plan["target"] + "/search?q=%3Cb%3E"))
        self.assertEqual([rule["id"] for rule in job["policyDefinition"]["rules"]], sorted(dast.ACTIVE_RULES))
        self.assertEqual((job["policyDefinition"]["defaultThreshold"], job["parameters"]["maxScanDurationInMins"], job["parameters"]["context"]), ("off", dast.SCAN_MINUTES, "scan"))
        self.assertEqual([job["type"] for job in dast.zap_plan(Path("traffic.har"), Path("out"), plan["target"])["jobs"]],
                         ["passiveScan-config", "import", "passiveScan-wait", "report"])
        # An attack changes the query: the alert finds its case by method and path, and names the parameter but not the value sent.
        raw = {"site": [{"alerts": [{"pluginid": "40012", "alertRef": "40012", "riskcode": "3", "confidence": "2", "count": "1", "instances": [
            {"uri": plan["target"] + "/search?q=%3Cscript%3E", "method": "GET", "param": "q", "attack": "<script>synthetic</script>"}]}]}]}
        finding = dast.project_alerts(raw, plan)[0]
        self.assertEqual((finding["observed_cases"], finding["unmapped_instances"], finding["active"], finding["params"]), (["search"], 0, "reflected XSS", ["q"]))
        self.assertNotIn("synthetic", json.dumps(finding))

    @unittest.skipUnless(os.environ.get("AGENT_TOOLS_DAST_ZAP_ARCHIVE") and os.environ.get("AGENT_TOOLS_DAST_JAVA"), "Explicit pinned ZAP archive and Java fixture required")
    def test_real_zap_attacks_the_marked_case_and_no_other(self):
        server, target = self.server(Reflecting)
        archive, java = Path(os.environ["AGENT_TOOLS_DAST_ZAP_ARCHIVE"]), os.environ["AGENT_TOOLS_DAST_JAVA"]
        with patch.object(dast, "INTERVAL", 0):
            directory, report = dast.run(self.scan_plan(target), archive, java, writes=True, active=True)
        self.addCleanup(lambda: shutil.rmtree(directory))
        self.assertEqual((report["zap"]["status"], report["zap"]["mode"], report["zap"]["scanned_cases"]), ("complete", "recorded-traffic-passive-and-active", ["search"]), directory)
        found = [finding for finding in report["findings"] if finding["rule"] == 40012]
        self.assertEqual([(finding["observed_cases"], finding["params"], finding["severity"]) for finding in found], [(["search"], ["q"], "high")], report)
        self.assertEqual((server.paths.count("/login"), server.paths.count("/quiet")), (1, 1))  # sent once each by the plan, never by the scan
        attacks = [cookie for path, cookie in zip(server.paths, server.heads) if path == "/search"]
        self.assertGreater(len(attacks), 20)
        self.assertEqual(set(attacks), {"sid=synthetic-session"})  # the scan asks as the identity the case had
        self.assertTrue(any("reset the instance" in gap for gap in report["coverage_gaps"]))
        self.assertNotIn("alert(", (directory / "report.json").read_text())
        # Without --active the mark changes nothing but a line that says so.
        with patch.object(dast, "INTERVAL", 0):
            plain, quiet = dast.run(self.scan_plan(target), archive, java, writes=True)
        self.addCleanup(lambda: shutil.rmtree(plain))
        self.assertEqual(quiet["zap"]["mode"], "recorded-traffic-passive")
        self.assertTrue(any("not given --active" in gap for gap in quiet["coverage_gaps"]), quiet["coverage_gaps"])


if __name__ == "__main__":
    unittest.main()
