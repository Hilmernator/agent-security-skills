import base64
import hashlib
import hmac
import json
import os
import sqlite3
import ssl
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import importlib.util

PROBE = Path(__file__).resolve().parents[1] / "skills/local-dast/scripts/probe.py"
SPEC = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/items/{id}": {"get": {
    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
    "responses": {"200": {"description": "ok"}}}}}}


class Exposed(BaseHTTPRequestHandler):
    """An app that hands out its git config and a backup, and fails on a negative id."""

    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/openapi.json":
            return self.answer(200, json.dumps(SPEC).encode(), "application/json")
        if self.path == "/api/_openapi":  # a description the app shows only to a signed-in user
            if self.headers.get("Authorization") != "Bearer dast-secret-value":
                return self.answer(401, b"sign in")
            return self.answer(200, json.dumps(SPEC).encode(), "application/json")
        if self.path == "/app/.env":  # an app served under a folder of its own
            return self.answer(200, b"APP_KEY=synthetic-not-a-secret\n")
        if self.path == "/.git/config":
            return self.answer(200, b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.invalid/x.git\n")
        if self.path == "/backup.zip":
            return self.answer(200, b"PK\x03\x04", "application/zip")
        if self.path.startswith("/items/"):
            try:
                number = int(self.path.split("/")[2])
            except ValueError:
                return self.answer(400, b"bad")
            return self.answer(500 if number < 0 else 200, b"Traceback" if number < 0 else b"{}", "application/json")
        self.answer(404, b"none")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(claims, key=b"secret"):
    head, body = b64(b'{"alg":"HS256","typ":"JWT"}'), b64(json.dumps(claims).encode())
    return f"{head}.{body}.{b64(hmac.new(key, f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


class Vulnerable(BaseHTTPRequestHandler):
    """A query built from text, a reflected parameter, a page that runs script and calls out, a verifier that trusts alg."""

    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="text/html", extra=()):
        body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/account-search" and "sid=signed-in" in self.headers.get("Cookie", ""):
            url = urlsplit("/search?" + url.query)
        q = parse_qs(url.query).get("q", [""])[0]
        if url.path == "/search":
            db = sqlite3.connect(":memory:")
            db.execute("create table items (name text)")
            db.executemany("insert into items values (?)", [("apple",), ("pear",)])
            try:
                rows = db.execute(f"select name from items where name = '{q}'").fetchall()
            except sqlite3.Error:
                return self.answer(500, "error")
            return self.answer(200, "<ul>" + "".join(f"<li>{escape(r[0])}</li>" for r in rows) + "</ul>")
        if url.path == "/login":  # a sign-in page: a cookie before sign-in and a CSRF token in the form
            return self.answer(200, '<form method="post"><input type="hidden" name="csrf_token" value="tok-123"><input name="user"></form>',
                               extra=[("Set-Cookie", "pre=1; Path=/")])
        if url.path == "/account-search":  # the same query built from text, only for a signed-in session
            return self.answer(302, "", extra=[("Location", "/login")])
        if url.path == "/rotating":  # a signed-in page that renews one of its cookies, a form token
            if "sid=first" not in self.headers.get("Cookie", ""):
                return self.answer(302, "", extra=[("Location", "/login")])
            return self.answer(200, '<a href="/inside">inside</a>', extra=[("Set-Cookie", "csrf=t1; Path=/; HttpOnly")])
        if url.path == "/sandboxed":  # an uploaded file served under a CSP sandbox: the page's storage cannot be opened
            return self.answer(200, "<html><body>a file</body></html>", extra=[("Content-Security-Policy", "sandbox")])
        if url.path == "/inside":  # the session is still needed, beside the new cookie
            good = {"sid=first", "csrf=t1"} <= {part.strip() for part in self.headers.get("Cookie", "").split(";")}
            return self.answer(200, "inside") if good else self.answer(302, "", extra=[("Location", "/login")])
        if url.path == "/echo":
            return self.answer(200, f"<html><body><p>You searched for {q}</p></body></html>")
        if url.path == "/page":
            return self.answer(200, "<html><body><script>localStorage.setItem('auth', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl');"
                                    "alert('dast-xss')</script><img src='http://outside.example/x.png'></body></html>",
                               extra=[("Set-Cookie", "sid=abc; Path=/")])
        if url.path == "/me":
            value = self.headers.get("Authorization", "")[len("Bearer "):]
            if not value:  # an API that keeps its JWT in a cookie
                value = next((part.strip()[3:] for part in self.headers.get("Cookie", "").split(";") if part.strip().startswith("at=")), "")
            try:
                head, body, signature = value.split(".")
                header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
                good = header["alg"].lower() == "none" or hmac.compare_digest(
                    b64(hmac.new(b"secret", f"{head}.{body}".encode(), hashlib.sha256).digest()), signature)
            except ValueError:
                good = False
            return self.answer(200 if good else 401, "{}", "application/json")
        self.answer(404, "none")


def _login(self):
    length = int(self.headers.get("Content-Length", 0))
    form = parse_qs(self.rfile.read(length).decode())
    good = form.get("user") == ["bob"] and form.get("password") == ["synthetic-pw"] and form.get("csrf_token") == ["tok-123"] \
        and "pre=1" in self.headers.get("Cookie", "")
    self.answer(303 if good else 200, "" if good else "Login failed", extra=[("Location", "/"), ("Set-Cookie", "sid=signed-in; Path=/")] if good else ())


def _api_login(self):
    """An API sign-in that answers with JWTs: in its JSON (the refresh token first), or in a cookie."""
    length = int(self.headers.get("Content-Length", 0))
    form = parse_qs(self.rfile.read(length).decode())
    if form.get("user") != ["bob"] or form.get("password") != ["synthetic-pw"]:
        return self.answer(401, '{"detail": "bad credentials"}', "application/json")
    access, refresh = token({"sub": "1"}), token({"sub": "1", "type": "refresh"}, key=b"refresh-key-not-common")
    if self.path == "/api/cookie-login":
        return self.answer(200, '{"ok": true}', "application/json", extra=[("Set-Cookie", f"at={access}; Path=/; HttpOnly")])
    self.answer(200, json.dumps({"refresh_token": refresh, "access_token": access, "token_type": "bearer"}), "application/json")


Vulnerable.do_POST = lambda self: _login(self) if self.path == "/login" else _api_login(self) if self.path.startswith("/api/") \
    else self.answer(404, "none")


def probe(*args, env=None):
    done = subprocess.run([sys.executable, str(PROBE), *args], capture_output=True, text=True, timeout=600, env={**os.environ, **(env or {})})
    return done.returncode, json.loads(done.stdout) if done.returncode != 2 or done.stdout.startswith("{") else done.stderr


def probe_module():
    spec = importlib.util.spec_from_file_location("probe_under_test", PROBE)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(PROBE.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(PROBE.parent))
    return module


class ProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Exposed)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)

    def test_a_probe_sends_only_to_the_loopback_instance(self):
        for origin in ("https://example.com", "http://10.0.0.1:80", "http://127.0.0.1", "http://127.0.0.1:8000/api", "http://user@127.0.0.1:8000"):
            code, said = probe("discover", origin, "--out", self.out)
            self.assertEqual(code, 2, origin)
            self.assertIn("only to http://127.0.0.1:PORT", said)

    def test_an_identity_comes_from_a_dast_variable_and_is_never_printed(self):
        code, said = probe("discover", self.origin, "--out", self.out, "--as", "owner", "Authorization", "HOME")
        self.assertEqual(code, 2)
        self.assertIn("DAST_ variable", said)

    def test_the_api_description_comes_from_the_target_or_a_file(self):
        code, said = probe("schema", self.origin, "http://127.0.0.1:1/openapi.json", "--out", self.out)
        self.assertEqual(code, 2)
        self.assertIn("same origin", said)

    @unittest.skipUnless(shutil.which("ffuf"), "ffuf not installed")
    def test_discovery_finds_what_no_route_declares(self):
        code, summary = probe("discover", self.origin, "--out", self.out, "--seconds", "30")
        self.assertEqual(code, 0)
        self.assertEqual({row["path"] for row in summary["found"]}, {"/.git/config", "/backup.zip", "/openapi.json"})
        code, summary = probe("discover", self.origin, "--out", self.out, "--seconds", "30", "--path", "/app")
        self.assertEqual(code, 0)
        self.assertIn("/app/.env", {row["path"] for row in summary["found"]})
        for wrong in (["--path", "/a/../b/"], ["--path", "/a/", "--path", "/b/"]):
            self.assertEqual(probe("discover", self.origin, "--out", self.out, *wrong)[0], 2)

    @unittest.skipUnless(shutil.which("nuclei") and Path.home().joinpath("nuclei-templates").is_dir(), "nuclei or its templates not installed")
    def test_nuclei_names_the_exposed_git_config(self):
        code, summary = probe("nuclei", self.origin, "--out", self.out, "--seconds", "60", "--tags", "git")
        self.assertEqual(code, 0)
        self.assertIn(("git-config", "/.git/config"), {(row["template"], row["path"]) for row in summary["found"]})

    @unittest.skipUnless(shutil.which("schemathesis"), "schemathesis not installed")
    def test_schemathesis_finds_the_server_error_and_sends_no_write_without_the_flag(self):
        token = "Bearer dast-secret-value"
        # The description is read as the first identity: Schemathesis alone would load it without the header and stop.
        code, said = probe("schema", self.origin, self.origin + "/api/_openapi", "--out", self.out, "--seconds", "30")
        self.assertEqual(code, 2, said)
        self.assertIn("pass --as", json.dumps(said))
        code, summary = probe("schema", self.origin, self.origin + "/api/_openapi", "--out", self.out, "--seconds", "30",
                              "--as", "owner", "Authorization", "DAST_PROBE_TEST", env={"DAST_PROBE_TEST": token})
        self.assertEqual(code, 0)
        self.assertIn("GET /items/{id}", {operation for row in summary["found"] if row["code"] == "ST101" for operation in row["operations"]})
        self.assertNotIn(token, json.dumps(summary))
        self.assertEqual(summary["phases"]["stateful"], "skip")


class AttackProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Vulnerable)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)

    def test_an_attack_on_a_write_needs_the_flag(self):
        code, said = probe("sql", self.origin, "--path", "/search", "--method", "POST", "--data", "q=a", "--out", self.out)
        self.assertEqual(code, 2)
        self.assertIn("--allow-writes", said)

    @unittest.skipUnless(shutil.which("sqlmap"), "sqlmap not installed")
    def test_sqlmap_finds_the_query_built_from_text(self):
        code, summary = probe("sql", self.origin, "--path", "/search?q=apple", "--out", self.out, "--seconds", "300")
        self.assertEqual(code, 0, summary)
        self.assertIn("Parameter: q (GET)", "".join(summary["found"]))

    def test_a_form_sign_in_gives_the_probes_its_cookies_and_never_prints_them(self):
        env = {"DAST_BOB_FORM": "user=bob&password=synthetic-pw"}
        with unittest.mock.patch.dict(os.environ, env):
            _, refused = probe_module().sign_in(self.origin, "bob", "/login", "DAST_BOB_FORM")  # no token: the form comes back
            identity, info = probe_module().sign_in(self.origin, "bob", "/login", "DAST_BOB_FORM", "csrf_token")
        self.assertEqual(refused, {"name": "bob", "status": 200, "cookies": ["pre"], "set_by_sign_in": []})
        self.assertEqual(identity[:2], ("bob", "Cookie"))
        self.assertIn("sid=signed-in", identity[2])
        self.assertEqual(info, {"name": "bob", "status": 303, "cookies": ["pre", "sid"], "set_by_sign_in": ["sid"]})
        with self.assertRaisesRegex(ValueError, "no form field named"):
            with unittest.mock.patch.dict(os.environ, env):
                probe_module().sign_in(self.origin, "bob", "/login", "DAST_BOB_FORM", "nonce")

    @unittest.skipUnless(shutil.which("sqlmap"), "sqlmap not installed")
    def test_sqlmap_reaches_a_query_behind_a_cookie_sign_in(self):
        code, summary = probe("sql", self.origin, "--path", "/account-search?q=apple", "--sign-in", "bob", "/login", "DAST_BOB_FORM",
                              "--csrf-field", "csrf_token", "--out", self.out, "--seconds", "300",
                              env={"DAST_BOB_FORM": "user=bob&password=synthetic-pw"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["signed_in"], [{"name": "bob", "status": 303, "cookies": ["pre", "sid"], "set_by_sign_in": ["sid"]}])
        self.assertIn("Parameter: q (GET)", "".join(summary["found"]))
        self.assertNotIn("signed-in", json.dumps({key: value for key, value in summary.items() if key != "found"}))

    @unittest.skipUnless(shutil.which("dalfox"), "dalfox not installed")
    def test_dalfox_finds_the_reflected_parameter(self):
        code, summary = probe("xss", self.origin, "--path", "/echo?q=a", "--out", self.out, "--seconds", "120")
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["found"], summary)

    @unittest.skipUnless(shutil.which("uv"), "uv not installed")
    def test_the_browser_sees_the_script_run_and_the_page_call_out(self):
        code, summary = probe("browser", self.origin, "--path", "/page", "--out", self.out, "--seconds", "120")
        self.assertEqual(code, 0, summary)
        self.assertIn({"page": "/page", "kind": "alert", "marker": True}, summary["found"])
        self.assertIn({"outside": "outside.example"}, summary["found"])
        self.assertIn({"name": "sid", "httpOnly": False, "secure": False, "sameSite": "Lax"}, summary["cookies"])
        self.assertEqual(summary["token_storage"], [{"store": "local", "key": "auth"}])

    @unittest.skipUnless(shutil.which("uv"), "uv not installed")
    def test_the_browser_keeps_its_session_when_a_page_sets_another_cookie(self):
        code, summary = probe("browser", self.origin, "--path", "/rotating", "--crawl", "--as", "user", "Cookie", "DAST_PROBE_COOKIE",
                              "--out", self.out, "--seconds", "120", env={"DAST_PROBE_COOKIE": "csrf=t0; sid=first"})
        self.assertEqual(code, 0, summary)
        self.assertEqual([(row["path"], row["status"]) for row in summary["pages"]], [("/rotating", 200), ("/inside", 200)])
        # the session cookie the probe put in is not reported as the app's; the token the app set, with its own flags, is
        self.assertEqual([(c["name"], c["httpOnly"]) for c in summary["cookies"]], [("csrf", True)])

    @unittest.skipUnless(shutil.which("uv"), "uv not installed")
    def test_the_browser_reads_a_sandboxed_page_whose_storage_cannot_be_opened(self):
        code, summary = probe("browser", self.origin, "--path", "/sandboxed", "--out", self.out, "--seconds", "120")
        self.assertEqual(code, 0, summary)
        self.assertEqual([(row["path"], row["status"]) for row in summary["pages"]], [("/sandboxed", 200)])

    def test_a_verifier_that_trusts_the_alg_and_a_common_key_is_named(self):
        code, summary = probe("jwt", self.origin, "--path", "/me", "--as", "user", "Authorization", "DAST_PROBE_JWT", "--out", self.out,
                              env={"DAST_PROBE_JWT": "Bearer " + token({"sub": "1"})})
        self.assertEqual(code, 0, summary)
        accepted = {row["variant"] for row in summary["found"]}
        self.assertTrue({"weak-signing-key", "alg-none", "forged-with-weak-key", "expired"} <= accepted, accepted)
        self.assertNotIn("signature-altered", accepted)
        self.assertNotIn("secret", json.dumps(summary).replace("secret\"", ""))

    def test_the_jwt_probe_signs_in_and_takes_the_access_token_from_the_answer_or_a_cookie(self):
        form = {"DAST_API_FORM": "user=bob&password=synthetic-pw"}
        for path, carrier in (("/api/login", "Authorization"), ("/api/cookie-login", "Cookie")):
            code, summary = probe("jwt", self.origin, "--path", "/me", "--sign-in", "user", path, "DAST_API_FORM", "--out", self.out, env=form)
            self.assertEqual(code, 0, summary)
            self.assertEqual(summary["signed_in"][0]["jwt_in"], carrier)
            self.assertIn("alg-none", {row["variant"] for row in summary["found"]})
            self.assertNotIn("eyJ", json.dumps(summary))
        code, said = probe("jwt", self.origin, "--path", "/me", "--sign-in", "user", "/api/login", "DAST_API_FORM", "--out", self.out,
                           env={"DAST_API_FORM": "user=bob&password=wrong"})
        self.assertEqual(code, 2)
        self.assertIn("no JWT", said)



class TlsProbeTest(unittest.TestCase):
    """The same apps behind a self-signed certificate for another name, as a development copy serves HTTPS."""

    @classmethod
    def setUpClass(cls):
        openssl = shutil.which("openssl")
        if not openssl:
            raise unittest.SkipTest("no openssl to make a throw-away certificate")
        cls.folder = Path(tempfile.mkdtemp())
        cert, key = cls.folder / "cert.pem", cls.folder / "key.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key), "-out", str(cert),
                        "-subj", "/CN=other.test"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.servers = []
        for handler in (Exposed, Vulnerable):
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            cls.servers.append(server)
        cls.exposed, cls.vulnerable = (f"https://127.0.0.1:{server.server_port}" for server in cls.servers)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
        shutil.rmtree(cls.folder)

    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)

    def test_only_loopback_may_be_reached_over_https(self):
        code, said = probe("discover", "https://example.com:443", "--out", self.out)
        self.assertEqual(code, 2)
        self.assertIn("127.0.0.1:PORT", said)

    @unittest.skipUnless(shutil.which("ffuf"), "ffuf not installed")
    def test_discovery_reaches_an_https_instance(self):
        code, summary = probe("discover", self.exposed, "--out", self.out, "--seconds", "30")
        self.assertEqual(code, 0, summary)
        self.assertIn("/.git/config", {row["path"] for row in summary["found"]})

    @unittest.skipUnless(shutil.which("sqlmap"), "sqlmap not installed")
    def test_sqlmap_signs_in_and_reaches_the_query_over_https(self):
        code, summary = probe("sql", self.vulnerable, "--path", "/account-search?q=apple", "--sign-in", "bob", "/login", "DAST_BOB_FORM",
                              "--csrf-field", "csrf_token", "--out", self.out, "--seconds", "300", env={"DAST_BOB_FORM": "user=bob&password=synthetic-pw"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["signed_in"][0]["set_by_sign_in"], ["sid"])
        self.assertIn("Parameter: q (GET)", "".join(summary["found"]))

    @unittest.skipUnless(shutil.which("dalfox"), "dalfox not installed")
    def test_dalfox_reaches_an_https_instance(self):
        code, summary = probe("xss", self.vulnerable, "--path", "/echo?q=a", "--out", self.out, "--seconds", "120")
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["found"], summary)

    @unittest.skipUnless(shutil.which("schemathesis"), "schemathesis not installed")
    def test_schemathesis_reaches_an_https_instance(self):
        code, summary = probe("schema", self.exposed, self.exposed + "/openapi.json", "--out", self.out, "--seconds", "30")
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["tested"], summary)

    @unittest.skipUnless(shutil.which("uv"), "uv not installed")
    def test_the_browser_reaches_an_https_instance(self):
        code, summary = probe("browser", self.vulnerable, "--path", "/page", "--out", self.out, "--seconds", "120")
        self.assertEqual(code, 0, summary)
        self.assertIn({"page": "/page", "kind": "alert", "marker": True}, summary["found"])

    @unittest.skipUnless(shutil.which("nuclei") and Path.home().joinpath("nuclei-templates").is_dir(), "nuclei or its templates not installed")
    def test_nuclei_reaches_an_https_instance(self):
        code, summary = probe("nuclei", self.exposed, "--out", self.out, "--seconds", "60", "--tags", "git")
        self.assertEqual(code, 0, summary)
        self.assertIn("git-config", {row["template"] for row in summary["found"]})

if __name__ == "__main__":
    unittest.main()
