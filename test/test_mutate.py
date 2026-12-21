import html
import json
import re
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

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
        try:
            sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except ValueError:
            return self.answer(400, "not JSON")
        if self.path == "/login" and sent.get("user") == "bob":
            return self.answer(200, "welcome", [("Set-Cookie", "sid=bob; Path=/")])
        if self.path == "/notes" and "sid=bob" in self.headers.get("Cookie", ""):
            self.server.notes.append(sent.get("text", ""))  # shown later on the list, unescaped
            return self.answer(303, "", [("Location", "/notes")])
        if self.path == "/hooks" and "sid=bob" in self.headers.get("Cookie", ""):
            return self.answer(201, "saved")  # any address at all, the server's own included
        self.answer(401, "no")


class Gate(Shop):
    """An admin page whose check compares the exact path, a redirect back to the Referer, posts whose Markdown links are kept as
    written, a search whose filter is JSON in the query and breaks on a quote, an item read whose id is put into a query as
    code, and hooks whose test fetches the saved address (a file is read; nothing leaves the machine)."""

    def do_GET(self):
        url = urlsplit(self.path)
        signed_in = "sid=bob" in self.headers.get("Cookie", "")
        if url.path.startswith("/admin") and signed_in:
            return self.answer(403, "forbidden") if url.path == "/admin" else self.answer(200, "admin panel")
        if url.path == "/go":
            return self.answer(302, "", [("Location", self.headers.get("Referer") or "/home")])
        if url.path == "/posts" and signed_in:
            shown = [re.sub(r"\[([^]]*)\]\(([^)]*)\)", r'<a href="\2">\1</a>', html.escape(post, quote=False)) for post in self.server.notes]
            return self.answer(200, "".join(f"<p>{post}</p>" for post in shown))
        if url.path == "/find" and signed_in:
            try:
                name = json.loads(parse_qs(url.query).get("filter", ["{}"])[0]).get("name", "")
            except (ValueError, AttributeError):
                return self.answer(400, "bad filter")
            return self.answer(500, "SQL syntax error near " + html.escape(name)) if "'" in name else self.answer(200, "found")
        if url.path == "/perms" and signed_in:
            if "action" not in parse_qs(url.query):
                return self.answer(400, json.dumps({"message": "missing parameter action"}))
            return self.answer(200, json.dumps([{"action": parse_qs(url.query)["action"][0]}]))
        if url.path == "/item" and signed_in:
            found = re.fullmatch(r"(\d+)(?: AND 1=(\d))?", parse_qs(url.query).get("id", [""])[0])
            if not found:
                return self.answer(400, "bad id")
            rows = ["<tr><td>a lamp with a long description of its shade</td></tr>"] if found.group(2) in (None, "1") else []
            return self.answer(200, "<table>" + "".join(rows) + "</table>")
        return super().do_GET()

    def do_POST(self):
        if self.path == "/posts":
            try:
                sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            except ValueError:
                return self.answer(400, "not JSON")
            self.server.notes.append(sent.get("body", ""))
            return self.answer(201, "posted")
        if self.path == "/sql" and "sid=bob" in self.headers.get("Cookie", ""):
            statement = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))["sql"]
            if statement.strip().startswith("SELECT LOAD_FILE"):  # a guard that matches the text it is shown
                return self.answer(400, json.dumps({"message": "statement not allowed: LOAD_FILE"}))
            return self.answer(200, "root:x:0:0:root:/root:/bin/sh" if "load_file" in statement.lower() else "[]")
        if self.path == "/hooks2" and "sid=bob" in self.headers.get("Cookie", ""):
            sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            self.server.hooks.append(sent["url"])
            return self.answer(201, json.dumps({"id": len(self.server.hooks)}))
        test = re.fullmatch(r"/hooks2/(\d+)/test", self.path)
        if test and "sid=bob" in self.headers.get("Cookie", ""):
            address = self.server.hooks[int(test.group(1)) - 1]
            if address.startswith("file://"):
                return self.answer(200, "root:x:0:0:root:/root:/bin/sh")  # what the fetch would have read
            return self.answer(200, "delivered") if address.startswith("http://127.") or address.startswith("http://[") else self.answer(502, "unreachable")
        return super().do_POST()


class Docs(Shop):
    """Two users with a document each. The list shows each user their own; `/docs/<id>` reads any document, `/safe/<id>` only
    the caller's."""

    owners = {"41": "bob", "57": "carol"}

    def who(self):
        found = re.search(r"sid=(bob|carol)", self.headers.get("Cookie", ""))
        return found and found.group(1)

    def do_GET(self):
        user, parts = self.who(), self.path.split("/")
        if not user:
            return self.answer(401, "sign in")
        if self.path == "/docs":
            return self.answer(200, json.dumps([{"id": int(key), "title": "a document"} for key, owner in self.owners.items() if owner == user]))
        if len(parts) == 3 and parts[1] == "page" and parts[2] in self.owners:  # a refusal that answers 200 and says so on the page
            said = '<div class="alert alert-error">Permission denied</div>' if self.owners[parts[2]] != user else "<h1>a document</h1>"
            return self.answer(200, f"<html><title>Document</title>{said}</html>")
        if len(parts) == 3 and parts[1] in ("docs", "safe") and parts[2] in self.owners:
            if parts[1] == "safe" and self.owners[parts[2]] != user:
                return self.answer(404, "no such document")
            return self.answer(200, json.dumps({"title": f"the notes {self.owners[parts[2]]} keeps about the quarterly budget and its many lines"}))
        return self.answer(404, "no such page")

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path == "/login" and sent.get("user") in ("bob", "carol"):
            return self.answer(200, "welcome", [("Set-Cookie", f"sid={sent['user']}; Path=/")])
        return self.answer(401, "no")


class Desk(Shop):
    """A page of forms: one that saves a note only with the page's fresh token, an empty draft field, a select's value and a
    title; a password change and a form sent to another origin, which a replay leaves alone."""
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/doc" and "sid=bob" in self.headers.get("Cookie", ""):  # an object's edit page, and its preview tab
            if "tab=preview" in url.query:
                fmt = getattr(self.server, "fmt", "default")
                return self.answer(200, "root:x:0:0:root:/root:/bin/sh" if fmt.endswith("etc/passwd") else "<p>preview</p>", [("Content-Type", "text/html")])
            return self.answer(200, '<html><a href="doc?id=1&amp;tab=preview">Preview</a><a href="/logout">out</a></html>', [("Content-Type", "text/html")])
        if url.path == "/export" and "sid=bob" in self.headers.get("Cookie", ""):  # reads a file no form names
            asked = parse_qs(url.query).get("file", [""])[0]
            return self.answer(200, "root:x:0:0:root:/root:/bin/sh" if asked.endswith("etc/passwd") else "id,name")
        if url.path == "/desk" and "sid=bob" in self.headers.get("Cookie", ""):
            token = f"tok{len(self.server.hooks)}x{threading.get_ident() % 1000}"
            self.server.hooks.append(token)
            return self.answer(200, '<html><form method="post" action="/desk"><input type="hidden" name="csrf" value="' + token + '">'
                               '<input type="hidden" name="draft" value=""><input name="owner" value="bob"><select name="kind"><option value="a">A</option><option value="b">B</option>'
                               '</select><input name="title"><button type="submit" name="go">Save</button></form>'
                               '<form method="post" action="/password"><input type="password" name="pw"><input name="again"></form>'
                               '<form action="https://elsewhere.example/x"><input name="q"></form></html>', [("Content-Type", "text/html")])
        super().do_GET()

    def do_POST(self):
        if self.path == "/doc" and "sid=bob" in self.headers.get("Cookie", ""):  # stores the file name the preview reads
            sent = {key: values[0] for key, values in parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).items()}
            self.server.fmt = sent.get("fmt", "default")
            return self.answer(303, "", [("Location", "/doc?id=1")])
        if self.path == "/desk" and "sid=bob" in self.headers.get("Cookie", ""):
            sent = {key: values[0] for key, values in parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(), keep_blank_values=True).items()}
            if sent.get("csrf") in self.server.hooks and sent.get("kind") == "a" and sent.get("draft") == "" and sent.get("title"):
                self.server.notes.append(sent["title"])
                return self.answer(303, "", [("Location", "/desk")])
            return self.answer(400, "bad form")
        super().do_POST()


class Board(Shop):
    """Cards each user makes, shown to the owner only, with a form token of the session on every page. Anyone signed in may
    edit or delete any card (no owner check); a rename checks the owner and refuses with a redirect, as a form app does."""

    def who(self):
        found = re.search(r"sid=(bob|carol)", self.headers.get("Cookie", ""))
        return found and found.group(1)

    def form(self):
        return {key: values[0] for key, values in parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).items()}

    def do_GET(self):
        user, token = self.who(), f'<input type="hidden" name="csrf" value="t-{self.who()}">'
        if not user:
            return self.answer(302, "", [("Location", "/login")])
        if self.path == "/":
            return self.answer(200, f"<html><h1>Home</h1>{token}</html>")
        card = self.server.cards.get(self.path.removeprefix("/cards/"))
        if card and card["owner"] == user:
            return self.answer(200, f"<html><h1>{html.escape(card['title'])}</h1>{token}</html>")
        return self.answer(404, "no such card")

    def do_POST(self):
        user = self.who()
        if self.path in ("/login", "/cards"):
            sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            if self.path == "/login" and sent.get("user") in ("bob", "carol"):
                return self.answer(200, "welcome", [("Set-Cookie", f"sid={sent['user']}; Path=/")])
            if self.path == "/cards" and user:
                key = str(len(self.server.cards) + 1)
                self.server.cards[key] = {"owner": user, "title": sent.get("title", "")}
                return self.answer(201, json.dumps({"id": int(key)}))
            return self.answer(401, "no")
        found = re.fullmatch(r"/cards/(\d+)/(edit|rename|delete)", self.path)
        sent = self.form()
        card = found and self.server.cards.get(found.group(1))
        if not user or not card or sent.get("csrf") != f"t-{user}":
            return self.answer(302, "", [("Location", "/login")])
        if found.group(2) == "delete":
            del self.server.cards[found.group(1)]
        elif found.group(2) == "edit" or card["owner"] == user:
            card["title"] = sent.get("title", "")
        return self.answer(302, "", [("Location", f"/cards/{found.group(1)}")])


class Site(Shop):
    """Pages a signed-in user reaches only by following links: the home page links to a page that links on, relatively, to a
    form; to sign out, to a delete done by a GET, to a style sheet and to another host. A visitor gets a public page that
    links to a page of its own."""

    def do_GET(self):
        url = urlsplit(self.path)
        if "sid=bob" not in self.headers.get("Cookie", ""):
            if url.path == "/about":
                return self.answer(200, '<html><a href="/about/team">team</a></html>')
            if url.path == "/about/team":
                return self.answer(200, "<html>the team</html>")
            return self.answer(302, "", [("Location", "/about")])
        if url.path in ("/logout", "/item"):
            self.server.notes.append(url.path + "?" + url.query)  # what a crawl must never ask
            return self.answer(200, "<html>done</html>")
        pages = {"/": '<a href="/p1">one</a><a href="/logout">out</a><a href="/item?id=3&amp;action=delete">del</a>'
                      '<a href="/static/app.css">css</a><a href="https://elsewhere.example/x">away</a>',
                 "/p1": '<a href="p3">three</a><a href="/p2#top">two</a>',
                 "/p2": '<form method="post" action="/p2"><input type="hidden" name="csrf" value="tok"><input name="title"></form>',
                 "/p3": "page three"}
        if url.path in pages:
            return self.answer(200, f"<html>{pages[url.path]}</html>")
        return self.answer(404, "no such page")


class Club(Shop):
    """A nickname bob saves on his profile, shown to him escaped and to the admin, on a page of the admin's own, as written."""

    def who(self):
        found = re.search(r"sid=(bob|alice)", self.headers.get("Cookie", ""))
        return found and found.group(1)

    def do_GET(self):
        user, nick = self.who(), getattr(self.server, "nick", "none")
        if self.path == "/profile" and user == "bob":
            return self.answer(200, f'<html><form method="post" action="/profile"><input name="nickname" value="{html.escape(nick)}"></form></html>')
        if self.path == "/admin/users" and user == "alice":
            return self.answer(200, f"<html><table><tr><td>bob</td><td>{nick}</td></tr></table></html>")
        return self.answer(404 if user else 302, "no")

    def do_POST(self):
        if self.path == "/login":
            sent = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            return self.answer(200, "welcome", [("Set-Cookie", f"sid={sent.get('user')}; Path=/")]) if sent.get("user") in ("bob", "alice") else self.answer(401, "no")
        if self.path == "/profile" and self.who() == "bob":
            self.server.nick = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).get("nickname", [""])[0]
            return self.answer(302, "", [("Location", "/profile")])
        return self.answer(403, "no")


class MutateTests(unittest.TestCase):
    def setUp(self, handler=Shop):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.notes, server.hooks, server.cards = [], [], {}
        self.server = server
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        self.target = f"http://127.0.0.1:{server.server_port}"
        self.out = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(self.out))
        for name in ("runs", "mutated"):
            (self.out / name).mkdir()

    def test_triage_takes_a_case_whose_after_list_is_empty(self):
        self.assertEqual(list(mutate.booleans({"m1-1-sqltrue": {"after": []}, "plain": {}}, {"m1-1-sqltrue": (200, 10), "plain": (200, 10)})), [])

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
        self.assertEqual((told["parameters"], told["left_out"]), (6, 0))  # the query, the id in the path, the sign-in's user and headers, the address, the refused read
        cases = [case for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"]]
        varied = [case for case in cases if case["id"].startswith("m")]
        # the sign-in's user: eight kinds, a scheme and two headers of elsewhere; the query: eight; the id in the path: seven (no
        # markup); the address: eight, a scheme and seven addresses inside (three spellings of loopback among them)
        self.assertEqual(len(varied), 11 + 8 + 7 + 16)
        self.assertIn("lamp'+(9871*13)+'\"+(9871*13)+\"", {unquote(case["path"].split("=", 1)[1]) for case in varied if case["id"].endswith("-concat") and case["path"].startswith("/search")})
        # The refused read is asked again where a router and its check can disagree, and none of those got through here.
        self.assertTrue([case for case in cases if case["id"].startswith("d") and case["path"] == "/items/7/"])
        # A sign-in is varied in a session of its own, so the identity the other variants use stays signed in.
        self.assertEqual({case["session"] for case in varied if case["path"] == "/login"} & {"bob"}, set())
        # and in the last plans, from the one it names on: failed sign-ins count toward a lockout of the account or the address
        late = told["plans"].index(told["sign_ins_from"])
        for index, name in enumerate(told["plans"]):
            login = [case for case in json.loads(Path(name).read_text())["cases"] if case["id"].startswith("m") and case["path"] == "/login"]
            self.assertEqual(bool(login), index >= late, name)
        reports = []
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                _, report = dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
            reports += report["cases"]
        failed = {row["id"].rsplit("-", 1)[1] for row in reports if row["id"].startswith("m") and row["state"] == "assertion-failed"
                  and any(case["id"] == row["id"] and case["path"].startswith("/search") for case in varied)}
        # the SQL error (a quote, and the two conditions in quotes) and the markup written back; the arithmetic and the path were not acted on
        self.assertEqual(failed, {"quote", "concat", "sqltrue", "sqlfalse", "markup"})
        inside = {row["id"].rsplit("-", 1)[1] for row in reports if row["state"] == "assertion-failed"
                  and any(case["id"] == row["id"] and case["path"] == "/hooks" for case in varied)}
        self.assertEqual(inside, {"loopback", "any", "file", "metadata", "v6loop", "mapped", "decimal"})  # the hook takes any address; the other kinds only had to not break it
        # The triage puts what the app acted on first, and names only the markers it sent.
        ranked = {(row["case"].rsplit("-", 1)[1], row["signal"]) for row in mutate.triage(self.out / "mutated") if row["path"].startswith("/search")}
        self.assertEqual(ranked, {("markup", "acted"), ("quote", "interpreter"), ("concat", "interpreter"), ("sqltrue", "interpreter"), ("sqlfalse", "interpreter")})
        signals = [row["signal"] for row in mutate.triage(self.out / "mutated")]
        self.assertEqual(signals, sorted(signals, key=["acted", "crossed", "interpreter", "status", "app-wide answer", "breaks on any change"].index))
        self.assertFalse([row for row in reports if row["id"].startswith("d") and row["state"] != "pass"])
        quiet = [row for row in reports if row["id"].startswith("m") and any(case["id"] == row["id"] and case["path"].startswith("/items/") for case in varied)]
        self.assertTrue(quiet and all(row["state"] == "pass" for row in quiet), quiet)

    def test_under_a_cap_every_request_first_parameter_gets_every_kind_before_any_second_parameter(self):
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "search", "path": "/search?q=lamp&sort=name", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "search-2", "path": "/search?q=desk&page=2", "session": "bob", "requires": ["sign-in"], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans"), "--max", "26"]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        varied = [case["id"] for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"] if re.match(r"m\d+-\d+-", case["id"])]
        kinds = {name.rsplit("-", 1)[1] for name in varied if name.split("-")[1] == "0"}
        self.assertTrue({"quote", "path", "markup", "cmd"} <= kinds, kinds)  # the first parameter got the late kinds too
        self.assertTrue(told["left_out_kinds"])  # and the run says what the cap cut

    def test_the_forms_a_page_shows_are_sent_with_its_own_token_and_then_varied(self):
        self.doCleanups()
        self.setUp(Desk)
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "desk", "path": "/desk", "session": "bob", "requires": ["sign-in"], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", "--forms", str(self.out / "runs"), str(self.out / "forms")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        self.assertEqual((told["pages"], told["forms"]), (1, 1))  # the password form and the other origin's are left alone
        written = json.loads(Path(told["plans"][0]).read_text())
        sent = next(case for case in written["cases"] if case.get("method") == "POST" and case["path"] == "/desk")
        self.assertEqual((sent["form"]["draft"], sent["form"]["owner"], sorted(sent["form"])), ("", "bob", ["csrf", "draft", "kind", "owner", "title"]))
        self.assertNotIn("tok", json.dumps(written))  # the token is taken when the plan runs, never written into it
        with patch.object(dast, "INTERVAL", 0):
            _, report = dast.run(written, writes=True, out=self.out / "runs")
        self.assertEqual({row["id"]: row["state"] for row in report["cases"]}[sent["id"]], "pass")
        self.assertTrue(any(note.startswith("dast-") for note in self.server.notes))
        # what the replay got through is varied by the next pass, field by field
        with patch("sys.stdout") as printed:
            mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")])
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        varied = [case for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"] if case["id"].startswith("m")]
        self.assertTrue([case for case in varied if case.get("form", {}).get("title", "").startswith("dast-") is False and case["path"] == "/desk"])

    def test_a_request_that_reads_or_sends_is_asked_with_the_names_no_form_shows(self):
        self.doCleanups()
        self.setUp(Desk)
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "export", "path": "/export?id=1", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "search", "path": "/search?q=lamp", "session": "bob", "requires": ["sign-in"], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")])
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        named = [case for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"] if "-n-" in case["id"]]
        self.assertEqual({case["path"].split("?")[0] for case in named}, {"/export"})  # a search reads and sends nothing
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
        found = {row["case"]: row["signal"] for row in mutate.triage(self.out / "mutated")}
        self.assertEqual({name.rsplit("-", 1)[1] for name, signal in found.items() if "-n-" in name and signal == "acted"}, {"file"}, found)

    def test_deepen_sends_the_forms_varies_what_worked_and_goes_on_where_it_stopped(self):
        import coverage
        import deepen
        self.doCleanups()
        self.setUp(Desk)
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "desk", "path": "/desk", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "export", "path": "/export?id=1", "session": "bob", "requires": ["sign-in"], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        self.assertEqual(coverage.deepened(self.out / "runs"), ["not done"])
        with patch("sys.stdout") as printed:  # no time at all: it stops before the first plan and says so
            self.assertEqual(deepen.main(["deepen.py", str(self.out / "runs"), "--max", "40", "--minutes", "0", "--http-only"]), 3)
        self.assertFalse(json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))["done"])
        with patch("sys.stdout") as printed:
            self.assertEqual(deepen.main(["deepen.py", str(self.out / "runs"), "--max", "40", "--http-only"]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        self.assertEqual((told["done"], told["steps"]["forms"]["forms"]), (True, 1))
        self.assertTrue(self.server.notes)  # the form went through with the page's own token
        self.assertIn("-n-file", " ".join(row["case"] for row in told["first"] if row["signal"] == "acted"))
        self.assertEqual(coverage.deepened(self.out / "runs"), [])
        # the variants are not varied again: the second pass had only what the first one mended or opened
        again = [case for name in Path(self.out / "runs" / "deepen" / "again").glob("*.json") for case in json.loads(name.read_text())["cases"]]
        self.assertFalse([case["id"] for case in again if case.get("after", [None])[0] in ("sign-in", "desk", "export", "g0-page")])

    def test_the_name_an_identity_signs_in_with_is_not_varied_where_a_write_sends_it_again(self):
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob", "password": "pw-1"}, "expect_status": [200]},
            {"id": "profile", "method": "POST", "path": "/profile", "session": "bob", "requires": ["sign-in"], "json": {"user": "bob", "bio": "hello"}, "expect_status": [200]},
            {"id": "settings", "method": "POST", "path": "/user/settings", "session": "bob", "requires": ["sign-in"], "form": {"full_name": "Bob B", "website": "x"}, "expect_status": [200]}]}
        varied = {case["json"]["user"] for case in mutate.each_variant(plan, plan["cases"][1], 200, 1) if "json" in case}
        self.assertEqual(varied, {"bob"})  # the bio was varied, the name it signs in with was not
        fields = {key for case in mutate.each_variant(plan, plan["cases"][2], 200, 2) for key, value in case.get("form", {}).items()
                  if value != plan["cases"][2]["form"][key]}
        self.assertEqual(fields, {"website"})  # a settings page's name fields are left alone

    def test_what_a_write_stores_is_read_on_the_pages_its_object_links_to(self):
        self.doCleanups()
        self.setUp(Desk)
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "edit", "path": "/doc?id=1", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "save", "method": "POST", "path": "/doc", "session": "bob", "requires": ["sign-in"], "form": {"id": "1", "fmt": "default"}, "expect_status": [303]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")])
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        cases = [case for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"]]
        linked = {case["path"] for case in cases if case["id"].endswith("-link")}
        self.assertEqual(linked, {"/doc?id=1&tab=preview"})  # the preview the edit page links to; not the sign-out
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
        found = {row["case"]: row["signal"] for row in mutate.triage(self.out / "mutated")}
        # read right after the variant that stored the path: at the end of the plan later variants had overwritten it
        self.assertEqual({name: signal for name, signal in found.items() if name.startswith("seen-")}, {"seen-m2-1-path-0": "acted"})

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

    def test_refusals_redirects_links_and_json_in_a_field_get_variants_of_their_own(self):
        self.doCleanups()
        self.setUp(Gate)
        plan = {"target": self.target, "cases": [
            {"id": "sign-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "admin", "path": "/admin", "session": "bob", "requires": ["sign-in"], "expect_status": [403]},
            {"id": "go", "path": "/go", "expect_status": [302]},
            {"id": "post", "method": "POST", "path": "/posts", "session": "bob", "requires": ["sign-in"], "json": {"body": "hello"}, "expect_status": [201]},
            {"id": "posts", "path": "/posts", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "find", "path": '/find?filter={"name":"lamp"}'.replace('"', "%22").replace("{", "%7B").replace("}", "%7D"), "session": "bob",
             "requires": ["sign-in"], "expect_status": [200]},
            {"id": "item", "path": "/item?id=7", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "hook", "method": "POST", "path": "/hooks2", "session": "bob", "requires": ["sign-in"], "json": {"url": "https://example.test/in"},
             "take": {"hook_id": ["id"]}, "expect_status": [201]},
            {"id": "hook-test", "method": "POST", "path": "/hooks2/{hook_id}/test", "session": "bob", "requires": ["hook"], "expect_status": [502]},
            {"id": "perms", "path": "/perms", "session": "bob", "requires": ["sign-in"], "expect_status": [200]},
            {"id": "sql-file", "method": "POST", "path": "/sql", "session": "bob", "requires": ["sign-in"], "json": {"sql": "SELECT LOAD_FILE('/etc/passwd')"}, "expect_status": [400]},
            {"id": "admin-view", "path": "/admin?action=dashboards:read", "session": "bob", "requires": ["sign-in"], "expect_status": [403]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
        found = {(row["case"], row["signal"]) for row in mutate.triage(self.out / "mutated")}
        acted = {name for name, signal in found if signal == "acted"}
        self.assertTrue(any(name.startswith("d") and name.endswith("-slash") for name in acted), found)  # /admin/ got through
        self.assertTrue(any(name.endswith("-h-referer") for name in acted), found)  # the redirect followed the Referer
        self.assertTrue(any(name.startswith("seen-") for name in acted), found)  # the javascript: link was rendered on the list
        self.assertIn("interpreter", {signal for name, signal in found if name.endswith("-quote") and name not in acted})  # the quote inside the JSON filter
        self.assertFalse([name for name in acted if name.endswith("-h-xfh")])  # the redirect ignores X-Forwarded-Host
        rows = {row["case"]: row for row in mutate.triage(self.out / "mutated")}
        # The id is code: the true condition answered as the original, the false one with no rows. The filter's name is data.
        self.assertEqual([row["path"].split("?")[0] for name, row in rows.items() if name.endswith("-boolean")], ["/item"])
        # The hook took a file address, and its test read the file back; the loopback address was delivered where the original was not.
        self.assertIn("acted", {row["signal"] for name, row in rows.items() if name.endswith("-file-fire0")}, rows.keys())
        self.assertIn("status", {row["signal"] for name, row in rows.items() if name.endswith("-loopback-fire0")}, rows.keys())
        # The search that wanted an action was sent again with the one the run sent elsewhere, and now works: the next
        # pass of mutate.py varies it like any request that worked.
        # The refused statement went through once wrapped in a common table expression and a subquery.
        self.assertTrue({"acted"} == {row["signal"] for name, row in rows.items() if name.startswith("c") and name.endswith(("-cte", "-sub"))}, rows.keys())
        # and it was also sent in each slot of a larger statement: a CTE before a set operation, each branch, a scalar, EXISTS
        sent = {case["id"].rsplit("-", 1)[1]: case["json"]["sql"] for name in told["plans"] for case in json.loads(Path(name).read_text())["cases"]
                if case["id"].startswith("c")}
        self.assertTrue(sent["ctesetop"].startswith("WITH dast AS (SELECT LOAD_FILE") and " UNION " in sent["ctesetop"], sent)
        self.assertTrue({"setopcte", "setopfirst", "intersect", "scalar", "exists", "having", "ordered"} <= sent.keys(), sent.keys())
        mended = [row for run in (self.out / "mutated").glob("*/report.json") for row in json.loads(run.read_text())["cases"] if row["id"].startswith("r")]
        self.assertIn(("pass", 200), {(row["state"], row.get("status")) for row in mended}, mended)

    def test_an_id_another_identity_was_shown_is_sent_where_the_first_sends_its_own(self):
        self.doCleanups()
        self.setUp(Docs)
        plan = {"target": self.target, "cases": [
            {"id": "bob-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "carol-in", "method": "POST", "path": "/login", "session": "carol", "json": {"user": "carol"}, "expect_status": [200]},
            {"id": "bob-docs", "path": "/docs", "session": "bob", "requires": ["bob-in"], "expect_status": [200]},
            {"id": "carol-docs", "path": "/docs", "session": "carol", "requires": ["carol-in"], "expect_status": [200]},
            {"id": "bob-doc", "path": "/docs/41", "session": "bob", "requires": ["bob-in"], "expect_status": [200]},
            {"id": "bob-safe", "path": "/safe/41", "session": "bob", "requires": ["bob-in"], "expect_status": [200]},
            {"id": "bob-page", "path": "/page/41", "session": "bob", "requires": ["bob-in"], "expect_status": [200]},
            {"id": "carol-page", "path": "/page/57", "session": "carol", "requires": ["carol-in"], "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", str(self.out / "runs"), str(self.out / "plans")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "mutated")
        rows = mutate.triage(self.out / "mutated")
        # carol's document, listed to her only, was read by bob on the route that checks no owner; the twin refused it, and
        # the page that refuses with a 200 said so, which is not a crossing
        self.assertEqual({(row["path"], row["signal"]) for row in rows if row["case"].startswith("x")}, {("/docs/57", "crossed"), ("/page/57", "status")})

    def test_a_write_is_sent_again_as_every_other_identity_and_judged_by_what_the_owner_reads_back(self):
        self.doCleanups()
        self.setUp(Board)
        page = {"csrf": {"body": 'name="csrf" value="([^"]+)"'}}
        bob = {"target": self.target, "cases": [
            {"id": "bob-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "bob-new", "method": "POST", "path": "/cards", "session": "bob", "json": {"title": "card-{run}"}, "take": {"card": ["id"]}, "expect_status": [201]},
            {"id": "bob-page", "path": "/cards/{card}", "session": "bob", "take": page, "expect_status": [200]},
            {"id": "bob-edit", "method": "POST", "path": "/cards/{card}/edit", "session": "bob", "form": {"csrf": "{csrf}", "title": "edit-{run}"}, "expect_status": [302]},
            {"id": "bob-view", "path": "/cards/{card}", "session": "bob", "requires": ["bob-edit"], "expect_status": [200]},
            {"id": "bob-rename", "method": "POST", "path": "/cards/{card}/rename", "session": "bob", "form": {"csrf": "{csrf}", "title": "renamed {run}"}, "expect_status": [302]},
            {"id": "bob-view2", "path": "/cards/{card}", "session": "bob", "requires": ["bob-rename"], "expect_status": [200]},
            {"id": "bob-new2", "method": "POST", "path": "/cards", "session": "bob", "json": {"title": "gone-{run}"}, "take": {"card2": ["id"]}, "expect_status": [201]},
            {"id": "bob-del", "method": "POST", "path": "/cards/{card2}/delete", "session": "bob", "form": {"csrf": "{csrf}", "confirm": "yes"}, "expect_status": [302]},
            {"id": "bob-gone", "path": "/cards/{card2}", "session": "bob", "requires": ["bob-del"], "expect_status": [404]},
            # an identity's own account: sent as another identity it only changes that identity's own, and renames it
            {"id": "bob-profile", "method": "POST", "path": "/user/settings", "session": "bob", "form": {"csrf": "{csrf}", "full_name": "Bob {run}"}, "expect_status": [302]}]}
        carol = {"target": self.target, "cases": [  # her session opens with the sign-in page, as a form app's does, then signs in
            {"id": "carol-page", "path": "/", "session": "carol", "expect_status": [302]},
            {"id": "carol-in", "method": "POST", "path": "/login", "session": "carol", "json": {"user": "carol"}, "expect_status": [200]},
            {"id": "carol-home", "path": "/", "session": "carol", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            for plan in (bob, carol):
                dast.run(plan, writes=True, out=self.out / "runs")
        with patch("sys.stdout") as printed:
            self.assertEqual(mutate.main(["mutate.py", "--matrix", str(self.out / "runs"), str(self.out / "plans")]), 0)
        told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
        (self.out / "matrix").mkdir()
        for name in told["plans"]:
            with patch.object(dast, "INTERVAL", 0):
                dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "matrix")
        rows = mutate.triage(self.out / "matrix")
        # carol edited and deleted bob's cards, with her own form token; her rename was refused with a redirect, as was every
        # write sent without a sign-in, and bob's own rename shows on his card, so the refusal is judged, not assumed
        self.assertEqual({(row["path"], row["signal"], tuple(row["markers"])) for row in rows if row["case"].startswith("w")},
                         {("/cards/{card}/edit", "crossed", ("as carol",)), ("/cards/{card2}/delete", "crossed", ("as carol",)),
                          # a new card has a page of its own, not the one read back: the making cannot be judged there, and says so
                          ("/cards", "unjudged", ("the owner's own write did not show on the page read back",))})
        self.assertEqual(told["writes"], 4)  # the card's making, its edit, its rename and its delete
        # what each identity's own writes changed, proven by its read-back: a list to set against what its role may do
        self.assertEqual({(row["method"], row["path"], row["as"]) for row in mutate.took_effect(self.out / "matrix")},
                         {("POST", "/cards/{card}/edit", "bob"), ("POST", "/cards/{card}/rename", "bob")})

    def test_an_address_is_sent_as_the_inside_in_every_spelling_and_a_host_field_as_a_host_inside(self):
        plan = {"target": "http://127.0.0.1:8080", "cases": [
            {"id": "in", "method": "POST", "path": "/login", "session": "s", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "mail", "method": "POST", "path": "/settings/mail", "session": "s", "form": {"smtp_host": "mail.example.test:25", "sender": "Reports team"}, "expect_status": [302]},
            {"id": "hook", "method": "POST", "path": "/hooks", "session": "s", "json": {"url": "https://example.test/x"}, "expect_status": [201]}]}
        sent = {case["id"]: case for case in mutate.each_variant(plan, plan["cases"][1], 302, 1)}
        self.assertEqual({name: case["form"]["smtp_host"] for name, case in sent.items() if name.startswith("m1-0-host")},
                         {"m1-0-hostloopback": "127.0.0.1:25", "m1-0-hostv6loop": "[::1]:25", "m1-0-hostmetadata": "169.254.169.254:25"})
        self.assertFalse(any("-host" in name for name in sent if name.startswith("m1-1-")))  # a sender's name is no host
        sent = {case["id"]: case["json"]["url"] for case in mutate.each_variant(plan, plan["cases"][2], 201, 2) if case["id"].startswith("m2-0-")}
        self.assertTrue({"http://[::1]:8080/", "http://[::ffff:127.0.0.1]:8080/", "http://2130706433:8080/"} <= set(sent.values()), sent)

    def test_each_identity_follows_the_links_its_pages_show_and_the_forms_it_finds_are_sent(self):
        self.doCleanups()
        self.setUp(Site)
        plan = {"target": self.target, "cases": [
            {"id": "visit", "path": "/about", "expect_status": [200]},
            {"id": "bob-open", "path": "/about", "session": "bob", "expect_status": [200]},  # a session opens with a page, then signs in
            {"id": "bob-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "bob-home", "path": "/", "session": "bob", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        for step in ("crawl1", "crawl2", "crawl3"):
            with patch("sys.stdout") as printed:
                mutate.main(["mutate.py", "--crawl", str(self.out / "runs"), str(self.out / step)])
            told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
            for name in told["plans"]:
                with patch.object(dast, "INTERVAL", 0):
                    dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "runs")
        asked = {(case.get("session"), case["path"]) for name in (self.out / "crawl1").glob("*.json") for case in json.loads(name.read_text())["cases"]}
        asked |= {(case.get("session"), case["path"]) for step in ("crawl2", "crawl3") for name in (self.out / step).glob("*.json")
                  for case in json.loads(name.read_text())["cases"]}
        self.assertTrue({"/p1", "/p2", "/p3"} <= {path for session, path in asked if session}, asked)
        self.assertIn((None, "/about/team"), asked)  # the visitor follows the visitor's links
        self.assertEqual(self.server.notes, [])  # never the sign-out, the GET that deletes, nor anything elsewhere
        self.assertFalse(any("static" in path or "elsewhere" in path for _, path in asked), asked)
        (self.out / "forms").mkdir()
        forms = mutate.form_plans(str(self.out / "runs"), self.out / "forms")[0]
        sent = [case for name in forms for case in json.loads(Path(name).read_text())["cases"] if case.get("method") == "POST"]
        self.assertEqual({case["path"] for case in sent}, {"/login", "/p2"})  # the form found by the crawl is sent signed in

    def test_a_value_one_identity_stores_is_followed_to_the_page_another_identity_reads_it_on(self):
        self.doCleanups()
        self.setUp(Club)
        plan = {"target": self.target, "cases": [
            {"id": "bob-in", "method": "POST", "path": "/login", "session": "bob", "json": {"user": "bob"}, "expect_status": [200]},
            {"id": "bob-profile", "path": "/profile", "session": "bob", "expect_status": [200]},
            {"id": "bob-save", "method": "POST", "path": "/profile", "session": "bob", "form": {"nickname": "dast-{run}"}, "expect_status": [302]},
            {"id": "alice-in", "method": "POST", "path": "/login", "session": "alice", "json": {"user": "alice"}, "expect_status": [200]},
            {"id": "alice-users", "path": "/admin/users", "session": "alice", "expect_status": [200]}]}
        with patch.object(dast, "INTERVAL", 0):
            dast.run(plan, writes=True, out=self.out / "runs")
        for step in ("--sweep", "--sweep-read", "--stored"):
            with patch("sys.stdout") as printed:
                mutate.main(["mutate.py", step, str(self.out / "runs"), str(self.out / step.strip("-"))])
            told = json.loads("".join(call.args[0] for call in printed.write.call_args_list if call.args[0].strip()))
            for name in told["plans"]:
                with patch.object(dast, "INTERVAL", 0):
                    dast.run(json.loads(Path(name).read_text()), writes=True, out=self.out / "runs")
        # the marker bob stored showed on the admin's page, so each kind of value went there, and the markup came back as written
        rows = [row for row in mutate.triage(self.out / "runs") if re.match(r"s\d+-", row["case"])]
        self.assertIn(("/admin/users", "acted", "markup"), {(row["path"], row["signal"], row["case"].split("-")[1]) for row in rows}, rows)
        self.assertFalse(any(row["path"] == "/profile" and row["signal"] == "acted" for row in rows), rows)  # bob's own page escapes it

    def test_an_identity_is_named_by_its_sign_in_whatever_page_its_session_opens_with_or_prefix_it_was_copied_under(self):
        plan = {"target": "http://127.0.0.1:8080", "cases": [
            {"id": "k0-page", "path": "/login", "session": "k0-bob", "expect_status": [200]},
            {"id": "k0-in", "method": "POST", "path": "/login", "session": "k0-bob", "form": {"login_username": "bob"}, "form_env": {"login_password": "DAST_BOB"}, "expect_status": [302]},
            {"id": "k0-home", "path": "/", "session": "k0-bob", "expect_status": [200]},
            {"id": "sr1-in", "method": "POST", "path": "/login", "session": "sr1-k3-olga", "json": {"token": "{t}"}, "expect_status": [200]},
            {"id": "sr1-home", "path": "/", "session": "sr1-k3-olga", "expect_status": [200]}]}
        self.assertEqual(mutate.identity(plan, plan["cases"][2]), "bob")
        self.assertEqual(mutate.identity(plan, plan["cases"][4]), "olga")
        self.assertEqual(mutate.signed_in_as(plan, plan["cases"][2]), {"bob"})

    def test_nothing_that_worked_means_no_plan(self):
        with patch("sys.stdout"):
            self.assertEqual(mutate.main(["mutate.py", str(self.out), str(self.out / "plans")]), 2)


if __name__ == "__main__":
    unittest.main()
