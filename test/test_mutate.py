import json
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "local-dast" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import dast  # noqa: E402
import mutate  # noqa: E402


class Shop(BaseHTTPRequestHandler):
    """A search that writes the query back unescaped and breaks on a quote, an item read by id, and a sign-in with a cookie."""

    def log_message(self, *args):
        pass

    def answer(self, status, text, headers=()):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        signed_in = "sid=bob" in self.headers.get("Cookie", "")
        if url.path == "/search" and signed_in:
            term = parse_qs(url.query).get("q", [""])[0]
            if "'" in term:
                return self.answer(500, "You have an error in your SQL syntax near '" + term + "'")
            return self.answer(200, f"<p>Results for {term}</p>")
        if url.path == "/notes" and signed_in:
            return self.answer(200, "<ul>" + "".join(f"<li>{note}</li>" for note in self.server.notes) + "</ul>")
        if url.path.startswith("/items/") and signed_in:
            return self.answer(200, "item") if url.path[7:].isdigit() else self.answer(404, "no such item")
        self.answer(401, "sign in")

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/login" and sent.get("user") == "bob":
            return self.answer(200, "welcome", [("Set-Cookie", "sid=bob; Path=/")])
        if self.path == "/notes" and "sid=bob" in self.headers.get("Cookie", ""):
            self.server.notes.append(sent.get("text", ""))  # shown later on the list, unescaped
            return self.answer(303, "", [("Location", "/notes")])
        if self.path == "/hooks" and "sid=bob" in self.headers.get("Cookie", ""):
            return self.answer(201, "saved")  # any address at all, the server's own included
        self.answer(401, "no")


class MutateTests(unittest.TestCase):
    def setUp(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
        server.notes = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        self.target = f"http://127.0.0.1:{server.server_port}"
        self.out = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(self.out))
        for name in ("runs", "mutated"):
            (self.out / name).mkdir()

    def test_each_parameter_of_a_request_that_worked_is_sent_again_with_what_an_interpreter_or_a_path_acts_on(self):
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "search", "path": "/search?q=lamp", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "item", "path": "/items/7", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "hook", "method": "POST", "path": "/hooks", "session": "bob", "requires": ["sign-in"], "json": {"url": "https://example.test/in"}, "expect_status": [201]},
            {"id": "refused", "path": "/items/7", "expect_status": [401]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        self.assertEqual((told["parameters"], told["left_out"]), (4, 0))  # the query, the id in the path, the sign-in's user, the address; not the refused read
        cases = [case for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"]]
        varied = [case for case in cases if case["id"].startswith("m")]
        self.assertEqual(len(varied), 5 + 4 + 5 + 5 + 4)  # no markup in a path segment; an address is also sent as four inside
        # A sign-in is varied in a session of its own, so the identity the other variants use stays signed in.
        self.assertEqual({case["session"] for case in varied if case["path"] == "/login"} & {"bob"}, set())
        reports = []
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                _, report = dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
            reports += report["cases"]
        failed = {row["id"].rsplit("-", 1)[1] for row in reports if row["id"].startswith("m") and row["state"] == "assertion-failed"
                  and any(case["id"] == row["id"] and case["path"].startswith("/search") for case in varied)}
        self.assertEqual(failed, {"quote", "markup"})  # the SQL error and the markup written back; the arithmetic and the path were not acted on
        inside = {row["id"].rsplit("-", 1)[1] for row in reports if row["state"] == "assertion-failed"
                  and any(case["id"] == row["id"] and case["path"] == "/hooks" for case in varied)}
        self.assertEqual(inside, {"loopback", "any", "file", "metadata"})  # the hook takes any address; the other kinds only had to not break it
        # The triage puts what the app acted on first, and names only the markers it sent.
        ranked = {(row["case"].rsplit("-", 1)[1], row["signal"]) for row in mutate.triage(self.out / "mutated") if row["path"].startswith("/search")}
        self.assertEqual(ranked, {("markup", "acted"), ("quote", "interpreter")})
        signals = [row["signal"] for row in mutate.triage(self.out / "mutated")]
        self.assertEqual(signals, sorted(signals, key=["acted", "interpreter", "status", "breaks on any change"].index))
        quiet = [row for row in reports if row["id"].startswith("m") and any(case["id"] == row["id"] and case["path"].startswith("/items/") for case in varied)]
        self.assertTrue(quiet and all(row["state"] == "pass" for row in quiet), quiet)

    def test_a_value_stored_and_shown_on_another_page_is_caught_where_it_is_shown(self):
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "note", "method": "POST", "path": "/notes", "session": "bob", "requires": ["sign-in"], "json": {"text": "milk"}, "expect_status": [303]},
            {"id": "notes", "path": "/notes", "session": "bob", "requires": ["sign-in"], "expect_status": [200], "expect_text": ["milk"]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        rows = []
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                rows += dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")[1]["cases"]
        failed = sorted(row["id"] for row in rows if row["state"] == "assertion-failed")
        # The save itself answered as always (a redirect); the list it shows on is where the markup and the command were caught.
        self.assertFalse([name for name in failed if name.startswith("m")], failed)
        self.assertTrue([name for name in failed if name.startswith("seen-") and name.endswith("notes")], failed)

    def test_nothing_that_worked_means_no_plan(self):
        with patch("sys.stdout"):
            self.assertEqual(mutate.main(["mutate.py", str(self.out), str(self.out / "plans")]), 2)


if __name__ == "__main__":
    unittest.main()
