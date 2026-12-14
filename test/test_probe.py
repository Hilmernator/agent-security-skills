import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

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


def probe(*args, env=None):
    done = subprocess.run([sys.executable, str(PROBE), *args], capture_output=True, text=True, timeout=600, env={**os.environ, **(env or {})})
    return done.returncode, json.loads(done.stdout) if done.returncode != 2 or done.stdout.startswith("{") else done.stderr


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

    @unittest.skipUnless(shutil.which("nuclei") and Path.home().joinpath("nuclei-templates").is_dir(), "nuclei or its templates not installed")
    def test_nuclei_names_the_exposed_git_config(self):
        code, summary = probe("nuclei", self.origin, "--out", self.out, "--seconds", "60", "--tags", "git")
        self.assertEqual(code, 0)
        self.assertIn(("git-config", "/.git/config"), {(row["template"], row["path"]) for row in summary["found"]})

    @unittest.skipUnless(shutil.which("schemathesis"), "schemathesis not installed")
    def test_schemathesis_finds_the_server_error_and_sends_no_write_without_the_flag(self):
        token = "Bearer dast-secret-value"
        code, summary = probe("schema", self.origin, self.origin + "/openapi.json", "--out", self.out, "--seconds", "30",
                              "--as", "owner", "Authorization", "DAST_PROBE_TEST", env={"DAST_PROBE_TEST": token})
        self.assertEqual(code, 0)
        self.assertIn("GET /items/{id}", {operation for row in summary["found"] if row["code"] == "ST101" for operation in row["operations"]})
        self.assertNotIn(token, json.dumps(summary))
        self.assertEqual(summary["phases"]["stateful"], "skip")


if __name__ == "__main__":
    unittest.main()
