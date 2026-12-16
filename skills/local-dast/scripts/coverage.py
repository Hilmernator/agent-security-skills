#!/usr/bin/env python3
"""Which of the app's routes the runs so far have exercised, and which they have not. Python 3.10+.

  coverage.py <routes.json> <out folder> [questions.json]

routes.json is the Routes list of step 3, one object per route the instance serves:

  [{"method": "GET", "path": "/api/docs/{id}"},
   {"method": "POST", "path": "/api/docs.info", "object": true},
   {"method": "POST", "path": "/api/import", "why_not": "needs the billing service, which the disposable copy does not run"},
   {"method": "GET", "path": "/api/me/{section}", "one_identity": "always the caller's own record; the segment is a tab name"},
   {"method": "POST", "path": "/reports.php?action=save", "object": true}]

A route whose path carries a query (`?action=save`) fits only the cases that send those values, in the query string or
in a form body: a page that does several things by one parameter is that many routes.

The out folder is the one given to `dast.py --out`; every run directory in it counts. A case counts for a route when it
ran (it got an answer) and its method and path fit the route; a route whose method is ANY fits every method. Prints one JSON object:

  missing         routes with no case that ran and no `why_not`
  one_identity    routes that name an object ({...}, :name or <name> in the path, or `"object": true` for an id that
                  travels in the body or the query string) and were sent by one identity only, with
                  no `one_identity` saying why that is enough: nobody asked whether a second user gets the same object
  never_worked    routes that name an object, have no `why_not` (no identity that may use it exists in the test), and
                  where no case passed with a success status (2xx or 3xx): nobody showed
                  that the route works for an object that exists, so a refusal there proves nothing. A case sent with a
                  made-up id gets a 404 from every route and asks none of them anything
  not_a_route     cases that ran against a path no route fits: the list is short of a route
  covered, excused, routes: counts

questions.json answers every question of step 4 (the list is QUESTIONS below), each with the cases that asked it or with
the reason the app gives it nothing to ask:

  {"id-in-body": {"cases": ["peer-moves-list-to-own-team", "list-still-owners"]},
   "race": {"why_not": "nothing is single-use and no request spends a balance"}}

  unanswered      questions with no entry, or an entry with neither cases nor `why_not`
  unasked         questions whose cases did not run in any run under the out folder
  unlisted        paths the instance announced about itself in an answer some run got (an OpenAPI or Swagger document,
                  an API path written in a script or page it served), under a first segment the list already uses,
                  that no route fits: the list was made from what the code declares, and the instance serves more.
                  `SCRIPT <path>` is a script of the instance's own that a page it served loads and no case has read:
                  read it (a GET in the next plan), and the paths written in it are compared too
  blocked         cases that never got an answer in any run, grouped by the head of their chain: the required case
                  that failed and its status (a 401, a 422 that names a field), or the runner's reason. Mend the head
                  from what the app said and run the chain again; a chain given up on is named in questions.json as
                  {"blocked": {"<case id>": "<what was tried>"}}

  deepen          ["not done"] until `deepen.py` has finished on this out folder: the forms the pages showed, every
                  parameter of every request that worked varied, and the triage

Exit 0 when all nine lists are empty, 1 otherwise, 2 when the input cannot be read.
It reads the private plans for methods, paths and identity labels only, and prints none of their values.
"""
import base64
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

# The questions of step 4. Every one is asked of this app, or the plan says why the app gives it nothing to ask.
QUESTIONS = {
    "id-in-body": "a write that names another object in its body or query (an owner, a parent, a tenant, a nested item), sent with another tenant's id",
    "field-not-yours": "a write that sets a field its caller may not set (a role, a flag, an owner)",
    "role-below": "a route meant for a role or permission, sent by the identity just below it",
    "more-than-allowed": "an answer that holds more of a record than its caller may see",
    "after-change": "what a change takes away, asked again afterwards with what was held before: a deleted, archived or unpublished object, a revoked link or key, a removed member, a lowered role",
    "stored-markup": "stored text read back in a page the server renders and in a mail it sends",
    "query-text": "a sort, filter or search value, or a name a directory looks up, that reaches a query",
    "sign-in": "sign-in: an empty password, the same answer and time for an unknown account, the limit, the session after sign-out",
    "reset": "password reset and invitations: the token's life, reuse, the link's host, the answer for an unknown address",
    "outbound": "what the app sends out: a server-side fetch, a stored credential and a changed address, who may make it send",
    "browser": "redirect targets, cross-origin answers, CSRF on a cookie session",
    "upload": "uploads: size, type, served content type, whose object",
    "race": "something single-use or a balance, sent several times at once",
    "published-secrets": "a key, password or token the project publishes in its example configuration",
    "tokens": "bearer tokens from an identity provider, an MCP endpoint",
    "key-scope": "an API key or token issued for one thing (a project, a dataset, one API), sent to another",
    "claimed-value": "a value the app ties to one identity or tenant (an e-mail, a user name, an invitation, a verified domain), claimed by another through every other route that takes it (sign-up, a profile change, accepting an invitation, a reset)",
    "public-id-reused": "an id another tenant shows in public (a content hash, an attachment or file UUID, an object key in a public page), sent where one's own object takes such an id (attach, link, upload by hash, a body's list of files)",
    "steering-setting": "one's own setting that steers a flow (a redirect preference, a notification target, a default branch or template), changed and the flow run again",
    # The rows of references/agents.md. An app with no model answers them all at once: {"model": {"why_not": "the app calls no model"}}.
    "model/tool-arguments": "a tool called with another's id, owner or tenant in its arguments",
    "model/tool-files": "a file or shell tool sent outside its folder",
    "model/tool-environment": "what a shell or code tool's process can read of the server's environment and configuration",
    "model/retrieval": "retrieval asked for another tenant's document",
    "model/injected-text": "an instruction in what a run reads (a document, a tool's result, a shared skill or prompt) acted on as the user",
    "model/output": "the model's answer shown as markup, and what the page that shows it may load",
    "model/anothers-run": "another's run or conversation approved, stopped, resumed, read or posted into",
    "model/shared-objects": "a shared agent, prompt, skill or connector changed, shadowed by name, or made visible by a member",
    "model/tool-credentials": "a tool's, connector's or model endpoint's stored secret after its address changed, and a user's own endpoint given the operator's",
    "model/connector-fetch": "the addresses a connector, a fetch tool, an MCP client or a discovery document may reach, redirects included",
    "model/spend": "runs at once against a balance; a limit on steps, tools or tokens per run",
}
PARAMETER = re.compile(r"\{[^/]*\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/]*>")
# A placeholder that stands for the rest of the path, several segments: {path}, {*rest}, {name:.*}, <path:name>, :path*, *, **.
TAIL = re.compile(r"\*|<path:|[{:<](?:path|rest|splat|wildcard|tail|filepath|subpath)\b|\.\*|\.\+", re.I)
# A literal header that picks the tenant a request acts in: the same account in another organisation is another identity.
TENANT = re.compile(r"org|tenant|workspace|team|project|account|company|realm", re.I)


def query_of(path):
    """The literal name=value pairs of a path's query string; a {placeholder} value is left out."""
    return {name: value for name, value in parse_qsl(path.partition("?")[2], keep_blank_values=True) if not PARAMETER.search(value)}


def pattern(path):
    """A route's path as a pattern, the query pairs it requires, and how literal it is (the better fit when two routes match).
    A route may name the query that selects what a page does (`/report.php?action=edit`): each action is then a route of its own."""
    parts = [part for part in path.split("?")[0].strip("/").split("/")]
    pieces, score = [], 0.0
    for part in parts:
        if not PARAMETER.search(part) and "*" not in part:
            pieces.append(re.escape(part))
            score += 1
        elif TAIL.search(part):
            pieces.append(".+")
            score -= 0.1  # the rest of the path: any other route that fits is the better fit
        else:
            # literal text beside a placeholder ({sha}.patch, {a}...{b}) must be there, and makes the route the better fit
            texts = PARAMETER.split(part)
            plain = all(not set("()[]^$|\\") & set(text) for text in texts)
            pieces.append("[^/]+?".join(re.escape(text) for text in texts) if plain else "[^/]+")
            score += 0.5 if plain and any(texts) else 0
    query = query_of(path)
    return re.compile("/" + "/".join(pieces) + "/?"), query, score + len(query)


CREDENTIAL = re.compile(r"authorization|cookie|token|api-?key|session", re.I)


def identity(case):
    # a credential taken from an answer and sent in headers ("token {carol_token}") is the identity of whoever it belongs to
    taken = sorted(value for key, value in (case.get("headers") or {}).items() if CREDENTIAL.search(key) and "{" in str(value))
    who = "+".join(taken) or case.get("session") or "+".join(sorted(case.get("headers_env", {}).values())) or "anonymous"
    tenant = sorted(f"{key}={value}" for key, value in (case.get("headers") or {}).items() if TENANT.search(key))
    return "@".join([who, *tenant])


def reports(out):
    """The report.json of every run under out, at any depth: a folder of runs may hold folders of runs."""
    return [path for path in Path(out).glob("**/report.json") if "private" not in path.relative_to(out).parts]


def ran_cases(out):
    """(method, path with every {name} as one segment, identity, case id, worked) for each case that got an answer in any run under out.
    `worked` says the case passed with a success status: the route did its work for that caller."""
    for report in sorted(reports(out)):
        plan = report.parent / "private" / "plan.json"
        if not plan.is_file():
            continue
        cases = {case["id"]: case for case in json.loads(plan.read_text())["cases"]}
        for row in json.loads(report.read_text())["cases"]:
            case = cases.get(row["id"])
            if case and "status" in row | ({"status": 0} if "answers" in row else {}) and "witness" not in case:
                worked = row.get("state") == "pass" and 200 <= row.get("status", 0) < 400
                path = re.sub(r"\{[a-z][a-z0-9_]*\}", "x", case["path"].split("?")[0])
                query = {**query_of(case["path"]), **{key: str(value) for key, value in case.get("form", {}).items() if isinstance(value, (str, int))}}
                yield case.get("method", "GET"), path + ("?" + urlencode(query) if query else ""), identity(case), case["id"], worked


def blocked(out, waived):
    """Cases that never got an answer in any run under out, grouped by the head of their chain: the case they require that
    failed (with its status), else the reason the runner gave. A chain is open until a later run sends its cases, or
    questions.json's `blocked` names the case with what was tried."""
    answered, waiting = set(), {}
    for report in sorted(reports(out), key=lambda path: path.stat().st_mtime):
        plan = report.parent / "private" / "plan.json"
        cases = {case["id"]: case for case in json.loads(plan.read_text())["cases"]} if plan.is_file() else {}
        rows = {row["id"]: row for row in json.loads(report.read_text())["cases"]}
        for row in rows.values():
            if row.get("state") in ("pass", "assertion-failed") or "status" in row or "answers" in row:
                answered.add(row["id"])
                continue
            head, status = None, None
            if row.get("gap") == "prerequisite-failed":
                head = next((name for name in cases.get(row["id"], {}).get("requires", []) if rows.get(name, {}).get("state") != "pass"), None)
                status = rows.get(head, {}).get("status")
            waiting[row["id"]] = (head or row.get("gap", row.get("state")), status)
    chains = {}
    for case, (head, status) in waiting.items():
        if case not in answered and case not in waived:
            chains.setdefault((head, status), []).append(case)
    return [{"head": head, "status": status, "waiting": sorted(cases)} for (head, status), cases in sorted(chains.items(), key=lambda item: str(item[0]))]


METHODS = {"get", "put", "post", "delete", "patch", "head", "options"}
# A path written in a script or a page the instance served: quoted, under a word, at least two segments.
LITERAL = re.compile(r"""["'`](/[A-Za-z][A-Za-z0-9_.-]*(?:/(?:[A-Za-z0-9_.:-]+|\$\{[^}]{1,40}\}|\{[^}/]{1,40}\}))+/?)["'`?]""")


SCRIPT = re.compile(r"""<script[^>]*\bsrc=["']([^"'?#]+\.m?js)""", re.I)
LIBRARY = re.compile(r"jquery|\.min\.js|/libs?/|node_modules|vendor|polyfill|i18n|bootstrap|/lib/", re.I)


def unread_scripts(out):
    """The scripts of the instance's own that its pages load and no run fetched."""
    loaded, read = set(), set()
    for har in Path(out).glob("**/private/traffic.har"):
        for entry in json.loads(har.read_text())["log"]["entries"]:
            page = urlsplit(entry["request"]["url"])
            read.add(page.path)
            content = entry["response"].get("content", {})
            if "html" in content.get("mimeType", ""):
                text = content.get("text", "")
                text = base64.b64decode(text).decode("utf-8", "replace") if content.get("encoding") == "base64" else text
                base = re.search(r"""<base[^>]*\bhref=["']([^"']+)""", text, re.I)
                for source in SCRIPT.findall(text):
                    where = urlsplit(urljoin(urljoin(entry["request"]["url"], base.group(1)) if base else entry["request"]["url"], source))
                    if where.hostname in (page.hostname, "localhost", "127.0.0.1") and not LIBRARY.search(where.path):
                        loaded.add(where.path)
    return sorted(loaded - read)[:20]


def announced(out):
    """(method or None, path) for each path the instance announced in an answer under out: the paths of an OpenAPI or Swagger
    document, and API paths written in the scripts and pages it served."""
    texts = [path.read_text(errors="replace") for path in Path(out).glob("**/openapi.json")]
    for har in Path(out).glob("**/private/traffic.har"):
        for entry in json.loads(har.read_text())["log"]["entries"]:
            content = entry["response"].get("content", {})
            text = content.get("text", "")
            texts.append(base64.b64decode(text).decode("utf-8", "replace") if content.get("encoding") == "base64" else text)
    for text in texts:
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        if isinstance(document, dict) and isinstance(document.get("paths"), dict) and ("openapi" in document or "swagger" in document):
            base = document.get("basePath") or ""
            servers = document.get("servers") or [{}]
            if not base and isinstance(servers[0], dict):
                base = re.sub(r"^[a-z]+://[^/]*", "", str(servers[0].get("url", "")))
            for path, operations in document["paths"].items():
                for method in (operations if isinstance(operations, dict) else {}):
                    if method.lower() in METHODS:
                        yield method.upper(), (base.rstrip("/") + "/" + path.lstrip("/")) if base.startswith("/") else path
        elif document is None:
            for path in LITERAL.findall(text[:9_000_000]):
                yield None, path


def unlisted(routes, out):
    """The announced paths no route fits, under a first segment some route has."""
    shaped = [(route["method"].upper(), pattern(route["path"])[0]) for route in routes]
    firsts = {route["path"].split("?")[0].strip("/").split("/")[0] for route in routes}
    found = set()
    for method, path in announced(out):
        sent = re.sub(r"\$\{[^}]*\}|\{[^}/]*\}", "x", path.rstrip("/") or "/")
        if sent.strip("/").split("/")[0] in firsts and not any((method in (None, verb) or verb in ("ANY", "*")) and regex.fullmatch(sent) for verb, regex in shaped):
            found.add(f"{method or 'ANY'} {path}")
    return sorted(found) + [f"SCRIPT {path}" for path in unread_scripts(out)]


def named(route):
    """Whether the route names an object: in its path, or (said by `object`) in its body or query string."""
    return bool(PARAMETER.search(route["path"]) or route.get("object"))


def coverage(routes, cases):
    shaped = [(route, *pattern(route["path"])) for route in routes]
    seen, stray, works = {index: set() for index in range(len(routes))}, set(), set()
    for method, sent, who, label, worked in cases:
        path, sent_query = sent.split("?")[0], dict(parse_qsl(sent.partition("?")[2], keep_blank_values=True))
        fits = [(literal, index) for index, (route, regex, query, literal) in enumerate(shaped)
                if route["method"].upper() in (method, "ANY", "*") and regex.fullmatch(path) and all(sent_query.get(name) == value for name, value in query.items())]
        best = max(fits)[0] if fits else None
        for literal, index in fits:  # every route that fits as well as the best: a path listed twice, or once as ANY
            if literal == best:
                seen[index].add(who)
                if worked:
                    works.add(index)
        if not fits:
            stray.add(label)
    name = lambda route: f"{route['method'].upper()} {route['path']}"
    missing = [name(route) for index, route in enumerate(routes) if not seen[index] and not route.get("why_not")]
    alone = [name(route) for index, route in enumerate(routes)
             if len(seen[index]) == 1 and named(route) and not route.get("one_identity")]
    return {"routes": len(routes), "covered": sum(bool(who) for who in seen.values()),
            "excused": sum(not seen[index] and bool(route.get("why_not")) for index, route in enumerate(routes)),
            "missing": missing, "one_identity": alone, "not_a_route": sorted(stray),
            "never_worked": [name(route) for index, route in enumerate(routes) if seen[index] and index not in works and named(route) and not route.get("why_not")]}


def questions(answers, ran):
    """The questions nobody answered, and those whose cases never ran."""
    if not isinstance(answers, dict) or any(not isinstance(entry, dict) for entry in answers.values()):
        raise ValueError
    asked = [name for name in QUESTIONS if not (name.startswith("model/") and answers.get("model", {}).get("why_not"))]
    unanswered = [name for name in asked if not (answers.get(name, {}).get("cases") or answers.get(name, {}).get("why_not"))]
    unasked = [name for name in asked if answers.get(name, {}).get("cases") and not set(answers[name]["cases"]) & ran]
    return {"unanswered": unanswered, "unasked": unasked}


def read_routes(path):
    routes = json.loads(Path(path).read_text())
    if not isinstance(routes, list) or not routes or any(
            not isinstance(route, dict) or not isinstance(route.get("method"), str) or not isinstance(route.get("path"), str)
            or not route["path"].startswith("/") or set(route) - {"method", "path", "why_not", "one_identity", "who", "object", "found"} for route in routes):
        raise ValueError("routes.json is a nonempty list of {method, path}")
    return routes


def deepened(out):
    """[] when deepen.py has finished on the out folder, else ["not done"]."""
    state = Path(out) / "deepen" / "deepen.json"
    try:
        return [] if json.loads(state.read_text()).get("done") else ["not done"]
    except (OSError, ValueError, AttributeError):
        return ["not done"]


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__)
        return 2
    try:
        routes = read_routes(argv[1])
        cases = list(ran_cases(argv[2]))
        answers = json.loads(Path(argv[3]).read_text()) if len(argv) == 4 else {}
        waived = answers.pop("blocked", {}) if isinstance(answers, dict) else {}
        if not isinstance(waived, dict) or not all(isinstance(reason, str) and reason.strip() for reason in waived.values()):
            raise ValueError
        result = {**coverage(routes, cases), **questions(answers, {case[3] for case in cases}), "unlisted": unlisted(routes, argv[2]),
                  "blocked": blocked(argv[2], waived), "deepen": deepened(argv[2])}
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({"status": "unreadable", "error": "routes.json is a nonempty list of {method, path} with optional who, object, why_not and one_identity; questions.json maps a question to {cases} or {why_not}; the folder holds dast.py runs"}))
        return 2
    print(json.dumps(result, indent=1))
    return 1 if any(result[name] for name in ("missing", "one_identity", "not_a_route", "never_worked", "unanswered", "unasked", "unlisted", "blocked", "deepen")) else 0


if __name__ == "__main__":
    __import__("_python").ensure()
    sys.exit(main(sys.argv))
