"""Plans that send every parameter of the requests that worked again with values an interpreter or a file path would act on.

    mutate.py <out folder> <plans folder> [--max N] [--newer-than FILE]

Reads every run under the out folder (report.json and private/plan.json), takes each case that passed with a success status,
and writes plans into the plans folder (mutate-01.json, ...) for dast.py. Each plan holds the cases a variant needs (its
sign-in, the cases its values come from) and, for each parameter of a case that worked (a query value, a form field, a JSON
value, an id in the path), one variant per kind below. A variant fails its assertion when the answer is a server error, shows
an interpreter's or a stack trace's words, evaluates the arithmetic it was sent, returns a system file, or writes the markup
back unescaped: each failed variant is a candidate. After the variants, each plan reads the pages of its run that worked again
(`seen-…` cases), and none may hold a trace of them: a value stored and shown later, on another page or to another user, is
caught there, and a markup trace names the variant that left it (`<dast-m4-2-markup>`). The links those pages hold to the script or
resource a write went to (an object's preview or other tabs) are read too, and right after each variant that writes a
path, a template, markup or a command (`seen-<variant>-<n>`): a later variant of the same field overwrites what it stored. A value that is a URL is also sent as an address inside (the instance
itself, also as `[::1]`, `[::ffff:127.0.0.1]` and one number, `[::]`, a file, cloud metadata), and the answer must refuse it;
a host name or address in a field named for a host (a mail host, a proxy, a server) is sent as a host inside, its port kept. Sign-ins are varied in a session of their own, so a failed variant does
not sign the run's identities out, and in the last plans (`sign_ins_from` names the first), since failed sign-ins count
toward a lockout that would refuse the other plans' sign-ins. Deletes, races, witnesses and env-filled fields are left as they are.

A request that was refused (401 or 403) is asked again where a router and its check can disagree (a trailing slash, `;x`,
`/./`, the case of a letter, an encoded character) and with the mode selectors the app reads elsewhere (`service=`,
`action=`); a success is a bypass. A redirect or a sign-in is sent with a Referer and a forwarded host of elsewhere, and
must not redirect there. A request whose path says it sends, fetches, renders or reads something is sent again
with the parameter names no form shows, a group at a time (`m…-n-file`, `-url`, `-tpl`, `-next`): the answer must not
hold the file or the computed number, nor redirect elsewhere. A text field also gets `javascript:` and `data:` links, which a page read again must not render. A
field that carries JSON as text is varied inside. Each value also gets a condition that holds and one that does not
(`7 AND 1=1`, `7 AND 1=2`): --triage names the parameter whose true condition was answered as the original and whose false
one otherwise. A write whose value is an address is sent again with each address inside, and then the plan's request that
makes the app use what it saved (a path word like test, sync, deliver or health, below the write or naming a value it takes)
is fired: its answer must not hold the file or the metadata, and should answer as it did. Every id an identity used or was
shown (a path segment after a resource's name, a query or JSON field named like an id, an id field of a JSON answer, a link
in a page) is kept by kind, and each request that worked is sent again with ids of its kind that only another identity saw
(`x…` cases); a success there reaches another identity's object, and --triage marks it `crossed`. An identity is the
credential a case carries, else its session's sign-in. A request that expected success and got a 400 or 422 naming what it
lacks (`missing parameter action`, `name is required`) is sent again with that field (`r…` cases), valued as the runs sent it
elsewhere, else as an id of that name an answer held: once it works, the next pass varies it like any other. A refused statement (a
value that begins like SQL, answered 400, 403 or 422) is sent again composed (`c…`: a CTE, a subquery, comments, mixed-case
keywords, stacked after a harmless one, and in each slot of a larger statement: a CTE before a set operation, each branch
of one, a scalar, EXISTS, HAVING, after ORDER BY), and a refused page under a page a visitor got; a success there is a bypass. Past --max (900), the bypasses,
headers and triggers go first, then every request's first parameter, with every kind, before any request's second.

Prints {"plans": [...], "variants": N, "parameters": N, "left_out": N, "left_out_kinds": {kind: N}}; exit 2 when the out folder holds no case that worked.

    mutate.py --forms <out folder> <plans folder>

The forms the runs' pages showed, sent: for each page that answered with success, a copy of it (`g…-page`) that takes what
the page fills in at run time (a hidden field such as a form token, a select's first option, a checked box), and each of its
forms on the app's own origin sent by the same identity with those values and a plain one in every other field (`g…-N`).
Sign-in, sign-out and password forms and forms sent elsewhere are left alone; an empty hidden field is sent empty, and one
whose value a later request cannot carry is left out. Writes forms-01.json, ...; prints {"plans": [...], "pages": N,
"forms": N}. A form that works is varied by the next plain pass like any other request.

    mutate.py --crawl <out folder> <plans folder>

As each identity (a sign-in taken over from its own plan, its credential, or none), the links to its own origin that the
HTML pages it got showed and that it has not asked yet, 90 a step and 400 in all: the pages a run reaches only by
following links, and with them the forms `--forms` sends. Never a sign-out, a link whose words say it deletes or changes
something (delete, remove, disable, reset, cancel, run, ...), a static file or another host. Prints {"plans": [...],
"pages": N}.

    mutate.py --sweep | --sweep-read | --stored <out folder> <plans folder>

Where a stored value is shown. `--sweep` sends each write that worked again with a token of its own in each text field
(`sw<n>f<k>` and the run's tag); `--sweep-read` reads, as each identity, every HTML page it got (150 at most, 900 in all); `--stored`
finds the tokens on the pages read and, for each field and each page and identity it showed to, another identity's page
first, sends the field again with markup, links, expressions, a path, a quote and a command, each followed by that page
read as that identity (`s<m>-<kind>-r`), which must not show what the value would make. --triage ranks those reads with the
other variants. Each prints {"plans": [...], and the writes, pages or places it found}.

    mutate.py --matrix <out folder> <plans folder>

Each write an identity made that worked, sent again as every other identity the runs signed in as (5 at most, without a
sign-in among them), each with a marker of its own (`mx<n><letter>`) in a field a page of the owner's showed after the
write; the owner then reads that page (`w<n>-<letter>-r`), which must not hold the marker. A form token the write carries
is taken from a page of the other identity's own. A delete of an object the plan made is sent by each other identity on a
fresh object, and the owner's read of it must still answer 200. The owner's own write with a marker comes last
(`w<n>-a-r`): when the owner's page does not show it, nothing was judged. A redirect or a 200 that refuses decides
nothing; what the owner reads back does. Writes whose path names settings, members, roles, keys, hooks, access or a
delete go first, 150 at most. Prints {"plans": [...], "writes": N, "left_out": {reason: N}}; --triage marks a marker the
owner read back, or a delete that took, `crossed` "as <identity>", and a write the owner's own page did not show
`unjudged`; it lists apart (`took_effect`) each write whose owner's own marked request showed, by identity, to set
against what that identity's role may do.

    mutate.py --triage <out folder>

After the plans have run: the failed variants and re-reads, strongest first (acted, interpreter, status), with the markers
this script sent that came back. Counted apart, as weak: a parameter that fails every kind on its status alone, and one
answer to one kind on five or more requests (the app's input filter, not the handler).
"""

import base64
import html
from html.parser import HTMLParser
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dast  # noqa: E402  the runner beside this one: its plan checks and its cut of a plan to what a case needs
import coverage  # noqa: E402  its list of the runs under a folder
import peek  # noqa: E402  its reading of what a page says about the request

PLAIN = re.compile(r"[A-Za-z0-9_.~-]{1,40}\Z")
PRODUCT = "128323"  # 9871 * 13: a page that shows it was asked to compute it
SIGNS = ["SQL syntax", "SQLSTATE", "syntax error at or near", "unterminated quoted string", "Unclosed quotation mark", "ORA-0",
         "sqlite3.", "psycopg", "Traceback (most recent call last)", "java.lang.", "freemarker", "groovy.lang", "javax.el",
         "<b>Warning</b>:", "<b>Fatal error</b>", ") gid=", "root:x:0:0", "[boot loader]"]
# The links the scheme kind sends, as a page that kept them writes them: exactly these, since many apps use javascript: links of their own.
LINKS = ['href="javascript:alert(document.domain)"', 'href="data:text/html,dast"']
KINDS = {  # name: (value from the original and the variant's id, the words its answer must not hold)
    "quote": (lambda value, tag: f"{value}'\"", lambda tag: SIGNS),
    "expr": (lambda value, tag: "{{9871*13}}${9871*13}#{9871*13}<%=9871*13%>%{9871*13}", lambda tag: [PRODUCT, *SIGNS]),
    # out of the string the value lands in, inside a template or an expression: '...'+(n)+'...' is computed where a bare
    # expression is only text
    "concat": (lambda value, tag: f"{value}'+(9871*13)+'\"+(9871*13)+\"", lambda tag: [PRODUCT, *SIGNS]),
    "path": (lambda value, tag: "../../../../../../../../../../etc/passwd", lambda tag: SIGNS),
    "cmd": (lambda value, tag: f"{value};id;`id`$(id)|id", lambda tag: SIGNS),
    "markup": (lambda value, tag: f"{value}<dast-{tag}>", lambda tag: [f"<dast-{tag}>", *SIGNS[:-3]]),
    # a link a sanitizer should drop: rendered from Markdown or kept in HTML, it runs or loads what the writer chose
    "scheme": (lambda value, tag: "[dast](javascript:alert(document.domain)) <a href=\"data:text/html,dast\">dast</a>",
               lambda tag: [*LINKS, *SIGNS[:-3]]),
    # A pair that differs in one digit: a query that takes the value as code answers the true one as it answered the original
    # and the false one otherwise, where a value taken as data gets the same answer to both. Compared in --triage.
    "sqltrue": (lambda value, tag: boolean(value, 1), lambda tag: SIGNS),
    "sqlfalse": (lambda value, tag: boolean(value, 2), lambda tag: SIGNS),
}
BODY_ONLY = {"scheme"}
NUMBER = re.compile(r"-?[0-9]+\Z|\{[a-z][a-z0-9_]*\}\Z")


def boolean(value, right):
    """value with a condition after it that holds (right 1) or not (right 2), written for a number or for text in quotes."""
    if isinstance(value, int) and not isinstance(value, bool) or NUMBER.match(str(value)):
        return f"{value} AND 1={right}"
    return f"{value}' AND '1'='{right}"  # kinds for text a page shows later, not for ids in a path or a query
# What a variant leaves behind where it is shown later (a stored name, a preview, another user's page): the pages that worked
# are read again after the variants, and none may hold the markup unescaped, the computed number, the file or the command's output.
TRACES = ["<dast-m", PRODUCT, "root:x:0:0", ") gid=", *LINKS]
VIEWS = 25
# A refusal (401, 403) is asked again the ways a router and the check in front of it can disagree about the path, and with the
# selectors the app reads elsewhere to pick a mode or an action; a success is a bypass.
SELECTORS = re.compile(r"service|action|mode|type|format|view|op|cmd|do|tab|scope", re.I)
NOT_SUCCESS = [301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 406, 409, 410, 411, 412, 413, 414, 415, 422, 429, 500, 501, 502, 503]
ELSEWHERE = "dast-elsewhere.invalid"
REFUSALS = [400, 401, 403, 404, 405, 409, 413, 415, 422]
URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.I)
# A value that is an address the server will call or open gets one the server must refuse to: itself, every address, a file,
# a cloud's metadata. Accepted with success, the guard that should stand between a user's address and the inside is missing.
INSIDE = {"loopback": "http://127.0.0.1:{port}/", "any": "http://[::]:{port}/", "file": "file:///etc/passwd",
          "metadata": "http://169.254.169.254/latest/meta-data/",
          # the spellings of the inside a guard that compares text misses: IPv6 loopback, IPv4 mapped into IPv6, one number
          "v6loop": "http://[::1]:{port}/", "mapped": "http://[::ffff:127.0.0.1]:{port}/", "decimal": "http://2130706433:{port}/"}
# A field named for a host the server connects to (a mail host, a proxy, a server) whose value is a host name or address,
# with or without a port: sent as a host inside, the port kept.
HOST_KEY = re.compile(r"host|smtp|server|proxy|relay|endpoint|domain", re.I)
HOSTLIKE = re.compile(r"(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|localhost|\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})?\Z", re.I)
HOSTS_INSIDE = {"loopback": "127.0.0.1", "v6loop": "[::1]", "metadata": "169.254.169.254"}
# A write that saved an address inside is followed by the request that makes the app use it (test, sync, deliver, ...), so
# that the fetch happens while the run looks: its answer must not hold the file or the metadata, and should answer as before.
TRIGGER = re.compile(r"(re)?(test|ping|sync|deliver|fetch|import|check|preview|refresh|send|run|verify|validate|connect|probe|pull|mirror|trigger|health)", re.I)


def acts(path):
    """True when a word of path (not a {name}) begins with a word like test, sync or deliver."""
    return any(TRIGGER.match(word) for word in re.split(r"[/_.-]+", re.sub(r"\{[^{}]*\}", "/", path.split("?")[0])))
FETCHED = ["ami-id", "instance-id"]  # with SIGNS, the 20 a check may list
# A write that ends the session or changes how it signs in: varied, it signs the run's identity out for every later case.
ENDS = re.compile(r"log_?out|sign_?out|password|passwd|two_factor|2fa|/delete\b|/leave\b", re.I)
KEPT = {"id", "path", "method", "headers", "headers_env", "json", "json_env", "form", "form_env", "multipart", "raw", "session", "requires", "timeout"}


HREF = re.compile(r"""href=["']([^"'#<>\s]{1,300})""", re.I)


def views(plan, report, bodies=None):
    """Re-reads of the GETs of a run that answered with success, each page and identity once: after the variants, none may hold
    a trace of them. A page's links to the script or resource a write of the plan went to (an object's other tabs, its
    preview, the list it shows in) are read too: what a write stored often shows only there."""
    cases, seen, out, linked = {case["id"]: case for case in plan["cases"]}, set(), [], []
    written = {case["path"].split("?")[0] for case in plan["cases"] if case.get("method", "GET") not in ("GET", "HEAD", "OPTIONS")}
    for row in report["cases"]:
        case = cases.get(row["id"])
        if (case and case.get("method", "GET") == "GET" and row.get("state") == "pass" and 200 <= row.get("status", 0) < 300
                and not {"witness", "parallel", "session_token"} & case.keys() and (case["path"], case.get("session")) not in seen):
            seen.add((case["path"], case.get("session")))
            again = {key: item for key, item in case.items() if key in KEPT}
            # judged on what it shows: a page that now redirects or refuses (the session a variant ended) is not a finding
            again.update({"id": f"seen-{len(out)}-{case['id']}"[:64].rstrip("-"), "expect_status": sorted({row["status"], 301, 302, 303, 307, 308, 401, 403, 404}),
                          "forbid_text": TRACES,
                          "requires": case.get("requires", []) + [case["id"]]})
            out.append(again)
            for href in HREF.findall((bodies or {}).get(case["id"], "")):
                link = urljoin(case["path"], html.unescape(href))
                if link.startswith("/") and not link.startswith("//") and link.split("?")[0] in written and "{" not in link and not ENDS.search(link):
                    linked.append((link, case, row["status"]))
    for link, case, status in linked:
        if (link, case.get("session")) in seen or len(out) >= 60:
            continue
        seen.add((link, case.get("session")))
        again = {key: item for key, item in case.items() if key in KEPT}
        again.update({"id": f"seen-{len(out)}-link", "path": link, "expect_status": sorted({200, status, 301, 302, 303, 307, 308, 400, 401, 403, 404}),
                      "forbid_text": TRACES, "requires": case.get("requires", []) + [case["id"]]})
        out.append(again)
    return out[:60]


SINCE = 0.0  # --newer-than: only the runs made after this time are varied; ids and values are still read from every run
VARIANT = re.compile(r"(?:[mdcxfws]\d+-|sw\d+-|sr\d+-|st\d+-|seen-|mx\d+[b-h]-)")  # the cases this script wrote: varied once, never again


def fresh(out):
    return [report for report in coverage.reports(out) if report.stat().st_mtime > SINCE]


# A write's value that a page reads later (a file name, a template, markup) shows only on that page, and only until the
# next variant of the same field overwrites it: those pages are read right after each such variant, not only at the end.
SECOND_ORDER = {"path", "expr", "concat", "markup", "cmd", "file", "tpl"}


def reads_after(variant, pages):
    """Reads of the pages linked to the resource a writing variant went to, right after it (`seen-<variant>-<n>`)."""
    if variant.get("method", "GET") in ("GET", "HEAD", "OPTIONS") or variant["id"].rsplit("-", 1)[-1] not in SECOND_ORDER:
        return []
    own = variant["path"].split("?")[0]
    linked = [page for page in pages if page["id"].endswith("-link") and page["path"].split("?")[0] == own][:3]
    return [{**page, "id": f"seen-{variant['id']}-{n}"[:64], "after": [variant["id"]]} for n, page in enumerate(linked)]


def html_bodies(report):
    """The HTML answers of a run by case id, from its private HAR."""
    har, bodies = report.parent / "private" / "traffic.har", {}
    for entry in json.loads(har.read_text())["log"]["entries"] if har.is_file() else []:
        content = entry["response"].get("content", {})
        if "html" in content.get("mimeType", "") and content.get("text"):
            text = content["text"]
            bodies[entry.get("comment")] = base64.b64decode(text).decode("utf-8", "replace") if content.get("encoding") == "base64" else text
    return bodies


def worked(out):
    """(plan, case, status, views) for each case that passed with a success status, newest run first, each request shape once.
    With --newer-than, a shape an older run already had is left out: the newer runs repeat the requests they vary."""
    seen = set()
    for report in sorted(coverage.reports(out), key=lambda path: (path.stat().st_mtime > SINCE, path.stat().st_mtime), reverse=SINCE == 0.0):
        source = report.parent / "private" / "plan.json"
        if not source.is_file():
            continue
        plan, answers = json.loads(source.read_text()), json.loads(report.read_text())
        older = report.stat().st_mtime <= SINCE
        cases, pages = {case["id"]: case for case in plan["cases"]}, None if older else views(json.loads(source.read_text()), answers, html_bodies(report))
        for row in answers["cases"]:
            case = cases.get(row["id"])
            if not case or VARIANT.match(row["id"]) or row.get("state") != "pass" or not (200 <= row.get("status", 0) < 400 or row.get("status") in (401, 403)):
                continue
            if {"witness", "parallel"} & case.keys() or case.get("method", "GET") == "DELETE" or (case.get("method", "GET") != "GET" and ENDS.search(case["path"])):
                continue
            # a refusal is asked again once per request, whoever was refused: the router's view of a path is the same for all
            shape = (row["status"] in (401, 403), case.get("method", "GET"), re.sub(r"/[0-9]+(?=/|$)|\{[a-z][a-z0-9_]*\}", "/x", case["path"].split("?")[0]),
                     tuple(sorted(dict(parse_qsl(urlsplit(case["path"]).query)))), tuple(sorted(case.get("form", {}))), tuple(sorted(case.get("json", {}) if isinstance(case.get("json"), dict) else [])))
            if shape not in seen:
                seen.add(shape)
                if not older:
                    yield plan, case, row["status"], pages


def parameters(case):
    """(place, key, value) for each value a variant may change: a query value, the last numeric or {name} segment of the path, a form
    field, a JSON value at any depth (its key is the path of keys and indexes)."""
    path, _, query = case["path"].partition("?")
    for key, value in parse_qsl(query, keep_blank_values=True):
        yield "query", key, value
        yield from nested("query", key, value)
    segments = path.split("/")
    for index in range(len(segments) - 1, 0, -1):
        if re.fullmatch(r"[0-9]+|\{[a-z][a-z0-9_]*\}", segments[index]):
            yield "segment", index, segments[index]
            break
    for key, value in case.get("form", {}).items():
        yield "form", key, value
        yield from nested("form", key, value)

    def leaves(value, trail):
        if isinstance(value, dict):
            for key, item in value.items():
                yield from leaves(item, (*trail, key))
        elif isinstance(value, list):
            for index, item in enumerate(value[:3]):
                yield from leaves(item, (*trail, index))
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool) and trail:
            yield "json", trail, value
    yield from leaves(case.get("json"), ())


def nested(place, key, value):
    """The values inside a field that carries JSON as text (a filter, a chart's settings): ("nested", (place, key, trail), value)."""
    if not isinstance(value, str) or value.lstrip()[:1] not in ("{", "["):
        return
    try:
        inner = json.loads(value)
    except ValueError:
        return

    def leaves(item, trail):
        if isinstance(item, dict):
            for name, part in list(item.items())[:20]:
                yield from leaves(part, (*trail, name))
        elif isinstance(item, list):
            for index, part in enumerate(item[:3]):
                yield from leaves(part, (*trail, index))
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool) and trail:
            yield "nested", (place, key, trail), item
    yield from leaves(inner, ())


def encoded(original, value):
    """value for a URL: a {name} the original began with stays a reference, everything else is percent-encoded."""
    original = str(original)
    if original.startswith("{") and value.startswith(original):
        return original + quote(value[len(original):], safe="")
    return quote(value, safe="")


def changed(case, place, key, value):
    """The case with one parameter set to value."""
    case = json.loads(json.dumps(case))
    if place in ("query", "segment"):
        path, mark, query = case["path"].partition("?")
        if place == "query":
            query = "&".join(f"{quote(name, safe='')}=" + (encoded(item, value) if name == key else quote(item, safe="{}"))
                             for name, item in parse_qsl(query, keep_blank_values=True))
        else:
            segments = path.split("/")
            segments[key] = encoded(segments[key], value)
            path = "/".join(segments)
        case["path"] = path + mark + query
    elif place == "form":
        case["form"][key] = value
    elif place == "nested":
        outer, name, trail = key
        current = dict(parse_qsl(case["path"].partition("?")[2], keep_blank_values=True)) if outer == "query" else case["form"]
        inner = json.loads(current[name])
        holder = inner
        for step in trail[:-1]:
            holder = holder[step]
        holder[trail[-1]] = value
        return changed(case, outer, name, json.dumps(inner, separators=(",", ":")))
    else:
        holder = case["json"]
        for step in key[:-1]:
            holder = holder[step]
        holder[key[-1]] = value
    return case


def variants(plan, case, status, number):
    """The variant cases of one case that worked, each after the case itself; a sign-in's marked to go last."""
    late = signs_in(plan, case)
    for variant in each_variant(plan, case, status, number):
        yield {**variant, "_late": True} if late else variant


def signs_in(plan, case):
    """Whether the case is a sign-in: it takes a session token, or it is the first case of its session."""
    first = {}
    for item in plan["cases"]:
        if "session" in item:
            first.setdefault(item["session"], item["id"])
    return "session_token" in case or first.get(case.get("session")) == case["id"]


ACCOUNT_PAGE = re.compile(r"settings|profile|account|/user\b|/me\b", re.I)  # where a write may rename the identity
ACCOUNT_FIELD = re.compile(r"user_?name|login|e_?mail|name|full_?name", re.I)


def signed_in_as(plan, case):
    """The values the sign-in of case's session sent, but its password: the account's name or address."""
    own = [item for item in plan["cases"] if "session" in item and item["session"] == case.get("session")]
    # the session's sign-in: its first write or token request (a form app's session opens with the sign-in page), else its first case
    sign_in = next((item for item in own if item.get("method", "GET") != "GET" or "session_token" in item), own[0] if own else None)
    if not sign_in or sign_in is case:
        return set()
    sent = {**(sign_in.get("form") or {}), **(sign_in.get("json") if isinstance(sign_in.get("json"), dict) else {})}
    return {value for name, value in sent.items() if isinstance(value, str) and len(value) >= 3 and not re.search(r"pass|secret|token|otp|code", name, re.I)}


def each_variant(plan, case, status, number):
    first = {}
    for item in plan["cases"]:
        if "session" in item:
            first.setdefault(item["session"], item["id"])
    signs_in = "session_token" in case or first.get(case.get("session")) == case["id"]
    base = {key: item for key, item in case.items() if key in KEPT}
    if signs_in:
        base["session"] = f"mutant-{number}"
        base.pop("requires", None)
    # a form that redirects when it saves shows itself again (200) when it refuses the value
    statuses = sorted({status, *REFUSALS} | ({200, 301, 302, 303} if 300 <= status < 400 else set()))
    # The name or address the identity signs in with, sent again in a profile or settings write: varied, it renames the
    # account and every later sign-in of the run fails. The sign-in itself is varied in a session of its own.
    own = set() if signs_in else signed_in_as(plan, case)
    for count, (place, key, value) in enumerate(parameters(case)):
        if place == "segment" and not str(value).isdigit() and not str(value).startswith("{"):
            continue
        if isinstance(value, str) and value in own or (ACCOUNT_PAGE.search(case["path"]) and ACCOUNT_FIELD.fullmatch(str(key))):
            continue
        for kind, (make, words) in KINDS.items():
            if place == "segment" and kind == "markup" or kind in BODY_ONLY and (place not in ("form", "json") or not isinstance(value, str)):
                continue
            tag = f"m{number}-{count}-{kind}"
            varied = changed(base, place, key, make(value, tag))
            varied.update({"id": tag, "expect_status": statuses, "forbid_text": words(tag), "after": [case["id"]]})
            yield varied
        if isinstance(value, str) and URL.match(value) and place != "nested":
            port = str(urlsplit(plan["target"]).port)
            for kind, address in INSIDE.items():
                varied = changed(base, place, key, address.replace("{port}", port))
                varied.update({"id": f"m{number}-{count}-{kind}", "expect_status": REFUSALS, "forbid_text": SIGNS, "after": [case["id"]]})
                yield varied
            yield from follow(plan, case, status, number, count, place, key, base, port)
        elif isinstance(value, str) and place in ("form", "json", "query") and HOST_KEY.search(str(key)) and HOSTLIKE.match(value):
            kept = HOSTLIKE.match(value).group(1) or ""
            for kind, host in HOSTS_INSIDE.items():
                varied = changed(base, place, key, host + kept)
                varied.update({"id": f"m{number}-{count}-host{kind}", "expect_status": REFUSALS, "forbid_text": SIGNS, "after": [case["id"]]})
                yield varied
    yield from headers_elsewhere(case, status, number, signs_in, base)
    if not signs_in:
        yield from hidden(case, status, number, base)


def triggers(plan, case):
    """The cases that make the app act on what case saved: a path with a word like test, sync or deliver below case's own path,
    or one that names a value case takes."""
    own, takes = case["path"].split("?")[0].rstrip("/"), set(case.get("take", {}))
    for other in plan["cases"]:
        if other is case or {"witness", "parallel", "session_token"} & other.keys() or other.get("method", "GET") == "DELETE":
            continue
        path = other["path"].split("?")[0]
        below = path[len(own):] if path.startswith(own + "/") else ""
        named = takes & set(dast.REFERENCE.findall(json.dumps(other)))
        if acts(below) or named and acts(path):
            yield other


def follow(plan, case, status, number, count, place, key, base, port):
    """For a write whose value is an address: the write again with each address inside, expected to succeed as the original did,
    then the triggers of what it saved, run only when it was saved. A value the original took is taken again under a new name,
    and the trigger asks for that one."""
    found = list(triggers(plan, case))[:2]
    if case.get("method", "GET") == "GET" or not found:
        return
    for index, (kind, address) in enumerate(INSIDE.items()):
        tag = f"f{number}-{count}-{kind}"
        names = {name: f"f{number}_{count}_{index}_{name}"[:32] for name in case.get("take", {})}
        made = changed(base, place, key, address.replace("{port}", port))
        made.update({"id": tag, "expect_status": [status], "after": [case["id"]], **({"take": {names[name]: where for name, where in case["take"].items()}} if names else {})})
        yield made
        for turn, other in enumerate(found):
            text = json.dumps({key: item for key, item in other.items() if key in KEPT})
            for name, new in names.items():
                text = text.replace("{" + name + "}", "{" + new + "}")
            fire = json.loads(text)
            fire.update({"id": f"{tag}-fire{turn}", "expect_status": other["expect_status"], "forbid_text": SIGNS + FETCHED,
                         "requires": [item for item in other.get("requires", []) if item != case["id"]] + [tag], "_needs": [other["id"], *other.get("requires", [])]})
            yield fire


# A request whose path says it sends, fetches, renders or reads something may take a parameter no form shows (the mail host,
# the template, the file, where to go next). Each group of common names is sent at once, with a value the answer shows the
# effect of; an app that ignores names it does not know answers as before.
OUTWARD = re.compile(r"(re)?(render|report|export|download|view|template|mail|email|file|image|print|pdf|attach|proxy|feed|avatar|thumb|"
                     r"convert|confirm|notif|share|invite|include|load|open|show|page)", re.I)
HIDDEN = {
    "file": (["file", "fileName", "filename", "path", "include", "doc", "document", "page", "src"], "../../../../../../../../../../etc/passwd"),
    "url": (["url", "uri", "link", "callback", "webhook", "endpoint", "feed", "image", "imageUrl", "source"], "file:///etc/passwd"),
    "tpl": (["template", "tpl", "view", "layout", "theme", "format", "screen"], "{{9871*13}}${9871*13}#{9871*13}"),
    "next": (["next", "redirect", "redirect_uri", "return", "returnTo", "returnUrl", "goto", "continue", "dest", "target"], f"https://{ELSEWHERE}/"),
}


def hidden(case, status, number, base):
    """The request again with the parameter names no form showed, one group of names per variant (`m…-n-<group>`)."""
    words = re.split(r"[/_.-]+", re.sub(r"\{[^{}]*\}", "/", case["path"].split("?")[0]))
    if not any(OUTWARD.match(word) or TRIGGER.match(word) for word in words if word):
        return
    for group, (names, value) in HIDDEN.items():
        varied = json.loads(json.dumps(base))
        known = set(dict(parse_qsl(urlsplit(varied["path"]).query))) | set(varied.get("form", {})) | set(varied.get("json", {}) if isinstance(varied.get("json"), dict) else [])
        added = {name: value for name in names if name not in known}
        if "form" in varied:
            varied["form"].update(added)
        elif isinstance(varied.get("json"), dict):
            varied["json"].update(added)
        else:
            path, _, query = varied["path"].partition("?")
            varied["path"] = path + "?" + "&".join(([query] if query else []) + [f"{name}={quote(item, safe='')}" for name, item in added.items()])
        words_of = [PRODUCT, *SIGNS] if group == "tpl" else SIGNS
        varied.update({"id": f"m{number}-n-{group}", "expect_status": sorted({status, 200, *NOT_SUCCESS}), "forbid_text": words_of, "after": [case["id"]]})
        if group == "next":
            varied["forbid_headers"] = {"Location": ELSEWHERE}
        yield varied


def headers_elsewhere(case, status, number, signs_in, base):
    """A redirect or a sign-in sent with a Referer and a forwarded host of elsewhere: the Location it answers must not follow them."""
    if not (300 <= status < 400 or signs_in):
        return
    for kind, header in (("referer", {"Referer": f"http://{ELSEWHERE}/next"}), ("xfh", {"X-Forwarded-Host": ELSEWHERE})):
        varied = json.loads(json.dumps(base))
        varied["headers"] = {**varied.get("headers", {}), **header}
        varied.update({"id": f"m{number}-h-{kind}", "expect_status": sorted({status, 200, *NOT_SUCCESS}), "forbid_headers": {"Location": ELSEWHERE},
                       "after": [case["id"]]})
        yield varied


def selectors(plan):
    """The query values the app reads to pick a mode or an action, from every case of the run: ("service", "upload-pack")."""
    found = []
    for case in plan["cases"]:
        for name, value in parse_qsl(case.get("path", "").partition("?")[2]):
            if SELECTORS.fullmatch(name) and PLAIN.fullmatch(value) and (name, value) not in found:
                found.append((name, value))
    return found[:6]


def denials(plan, case, number, public=()):
    """A refused request asked again where a router and its check may disagree: a trailing slash, a parameter after `;`, a
    `/./`, the case of a letter, an encoded character, and the selectors the app reads elsewhere."""
    path, mark, query = case["path"].partition("?")
    segments = path.split("/")
    last = segments[-1]
    if not last or "{" in last:
        return
    forms = {"slash": path + "/", "semicolon": path + ";dast", "dot": "/" + segments[1] + "/." + path[len(segments[1]) + 1:] if len(segments) > 2 else None,
             "case": "/".join(segments[:-1] + [last.swapcase()]) if last.lower() != last.upper() else None,
             "encoded": "/".join(segments[:-1] + ["%{:02X}".format(ord(last[0])) + last[1:]]) if last[0].isalnum() else None}
    # under a page that answered a visitor, as a router that checks the first match sees it
    for letter, page in zip("ab", [page for page in public if page.split("/")[:2] == segments[:2] and page != path][:2]):
        forms[f"public-{letter}"] = page.rstrip("/") + "/" + last
        forms[f"dotsemi-{letter}"] = page.rstrip("/") + "/..;/" + "/".join(segments[2:])
    for name, value in selectors(plan):
        if f"{name}=" not in query:
            forms[f"sel-{name}"] = path + "?" + (query + "&" if query else "") + f"{name}={value}"
    base = {key: item for key, item in case.items() if key in KEPT}
    for kind, varied_path in forms.items():
        if not varied_path:
            continue
        if not kind.startswith("sel-") and mark:
            varied_path += "?" + query
        varied = {**base, "path": varied_path, "id": f"d{number}-{kind}"[:64], "expect_status": NOT_SUCCESS, "after": [case["id"]]}
        yield varied


# The ids each identity was shown or used: a value one identity never saw, sent in another's request where a value of its
# kind goes, must be refused. A success there reaches another identity's object.
IDLIKE = re.compile(r"[0-9]{1,12}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{8,40}\Z")
IDKEY = re.compile(r"(?:^|_|-)(?:id|uid|uuid|key|slug|oid|sha)$|(?:Id|Uid|UUID|Key)$")
LINK = re.compile(r"""href=["'](/[^"'?#]{1,200})""")
USERISH = re.compile(r"user|login|email|name|account", re.I)
SWAPS = 2  # values of one kind from one other identity


def identity(plan, case):
    """Who asks a case, across runs that name it differently: the variables of a credential the case carries itself, else
    the user its session's sign-in names, the variables its credentials come from, or the session's name without a number
    at the end."""
    own = sorted(variable for key, variable in case.get("headers_env", {}).items() if key.lower() in ("authorization", "cookie", "x-api-key", "private-token"))
    if own:
        return "+".join(own)
    session = case.get("session")
    if not session:
        return "anonymous"
    # the cases of the session up to its sign-in (a form app's session opens with the sign-in page, a GET, before it)
    for case in plan["cases"]:
        if case.get("session") != session:
            continue
        for body in (case.get("json"), case.get("form")):
            if isinstance(body, dict):
                for key, value in body.items():
                    if USERISH.search(key) and isinstance(value, str) and not value.startswith("{"):
                        return value.lower()
        variables = sorted({*case.get("headers_env", {}).values(), *case.get("form_env", {}).values(), *case.get("json_env", {}).values()})
        if variables:
            return "+".join(variables)
        if case.get("method", "GET") != "GET" or "session_token" in case:
            break
    # a session this script copied from a plan of the run's keeps the run's name after its prefixes
    return re.sub(r"[0-9]+\Z", "", re.sub(r"\A(?:(?:mx\d+[b-h]|k\d+|sr\d+|st\d+|mutant)-)+", "", session))


def idlike(value):
    """An id, or a whole {name} filled from an answer."""
    return bool(IDLIKE.fullmatch(str(value)) or dast.WHOLE.match(str(value)))


def slots(path):
    """(index, kinds) for each id-like segment of a path: named by the segment before it, and by the one before that when
    that one is itself a word like uid."""
    segments = path.split("?")[0].split("/")
    for index in range(2, len(segments)):
        if idlike(segments[index]) and not idlike(segments[index - 1]) and "{" not in segments[index - 1]:
            before = segments[index - 1].lower()
            if IDKEY.search(before) or before in ("id", "uid", "key"):  # /dashboards/uid/<x>: a uid of a dashboard, not of anything
                if index > 2 and "{" not in segments[index - 2]:
                    yield index, {f"{before}@{segments[index - 2].lower()}"}
            else:
                yield index, {before, f"id@{before}"}


def harvest(out):
    """{identity: {kind: [values]}} and {identity: values seen}: from the paths and query values of every request that
    worked, the id fields of every JSON answer and the links of every page."""
    found, seen = {}, {}

    def keep(who, kinds, value):
        value = str(value)
        if IDLIKE.fullmatch(value):
            for kind in kinds:
                found.setdefault(who, {}).setdefault(kind, [])
                if value not in found[who][kind]:
                    found[who][kind].append(value)

    for report in coverage.reports(out):
        source, har = report.parent / "private" / "plan.json", report.parent / "private" / "traffic.har"
        if not source.is_file() or not har.is_file():
            continue
        plan = json.loads(source.read_text())
        cases = {case["id"]: case for case in plan["cases"]}
        for entry in json.loads(har.read_text())["log"]["entries"]:
            case = cases.get(entry.get("comment"))
            if not case:
                continue
            who = identity(plan, case)
            url, status = urlsplit(entry["request"]["url"]), entry["response"].get("status", 0)
            content = entry["response"].get("content", {})
            text = content.get("text", "")
            if content.get("encoding") == "base64":
                text = base64.b64decode(text).decode("utf-8", "replace")
            # a value long enough to be one object's (a uuid, a key) counts as seen anywhere it shows; a short number only where an id goes
            seen.setdefault(who, set()).update(re.findall(r"[A-Za-z0-9_-]{8,40}", url.path + "?" + url.query + " " + text))
            if not 200 <= status < 300:
                continue
            for index, kinds in slots(url.path):
                keep(who, kinds, url.path.split("/")[index])
            for key, value in parse_qsl(url.query):
                keep(who, {key.lower()}, value)
            for link in LINK.findall(text)[:200]:
                for index, kinds in slots(link):
                    keep(who, kinds, link.split("/")[index])
            try:
                answer = json.loads(text)
            except ValueError:
                continue
            literals = [part.lower() for part in url.path.split("/") if part and not IDLIKE.fullmatch(part)]
            stack = [answer]
            while stack and len(stack) < 5000:
                item = stack.pop()
                if isinstance(item, dict):
                    for key, value in item.items():
                        if isinstance(value, (dict, list)):
                            stack.append(value)
                        elif IDKEY.search(key) and not isinstance(value, bool):
                            keep(who, {key.lower(), *(f"{key.lower()}@{part}" for part in literals), *(f"id@{part}" for part in literals if key == "id")}, value)
                elif isinstance(item, list):
                    stack.extend(item[:100])
    return found, seen


def swaps(plan, case, number, found, seen):
    """The case again with another identity's ids where its own go: in the path, in a query value, in a JSON id field."""
    mine = identity(plan, case)
    base = {key: item for key, item in case.items() if key in KEPT}
    places = [("segment", index, kinds) for index, kinds in slots(case["path"])]
    places += [("query", key, {key.lower()}) for key, value in parse_qsl(case["path"].partition("?")[2]) if IDKEY.search(key) and idlike(value)]
    if isinstance(case.get("json"), dict):
        places += [("json", (key,), {key.lower()}) for key, value in case["json"].items() if IDKEY.search(key) and idlike(value)]
    for count, (place, key, kinds) in enumerate(places):
        for turn, (other, theirs) in enumerate(sorted(found.items())):
            if other == mine:
                continue
            own = {value for kind in kinds for value in found.get(mine, {}).get(kind, [])} | seen.get(mine, set())
            values = [value for kind in sorted(kinds) for value in theirs.get(kind, []) if value not in own]
            for letter, value in zip("ab", list(dict.fromkeys(values))[:SWAPS]):
                varied = changed(base, place, key, int(value) if place == "json" and isinstance(case["json"][key[0]], int) and value.isdigit() else value)
                varied.update({"id": f"x{number}-{count}-{chr(97 + turn % 26)}{letter}", "expect_status": NOT_SUCCESS, "forbid_text": SIGNS, "after": [case["id"]]})
                yield varied


# A refusal that names what it lacks: the request is sent again with it, so that a chain stopped by one missing field goes on.
NAMES_MISSING = [re.compile(r"(?:missing|required|requires|must (?:provide|specify|set|include)|no)\s+(?:the\s+)?(?:parameter|field|argument|value|property|key)?\s*[:=]?\s*['\"`]?([A-Za-z_][A-Za-z0-9_-]{0,39}(?:\.[A-Za-z_][A-Za-z0-9_-]{0,39})*)['\"`]?", re.I),
                 re.compile(r"['\"`]?([A-Za-z_][A-Za-z0-9_-]{0,39}(?:\.[A-Za-z_][A-Za-z0-9_-]{0,39})*)['\"`]?\s+(?:is|are)\s+(?:required|missing|mandatory|not set|empty)", re.I)]
NOT_NAMES = {"the", "a", "an", "is", "are", "this", "field", "parameter", "value", "required", "missing", "body", "request", "data", "input", "json", "content", "permission", "access", "csrf", "token", "authorization", "authentication", "session", "user", "login"}


def refused_for(out):
    """(plan, case, names) for each case that expected success and got a 400 or 422 whose answer names what it lacks, each
    request once."""
    done = set()
    for report in sorted(fresh(out), key=lambda path: path.stat().st_mtime, reverse=True):
        source, har = report.parent / "private" / "plan.json", report.parent / "private" / "traffic.har"
        if not source.is_file() or not har.is_file():
            continue
        plan = json.loads(source.read_text())
        cases, texts = {case["id"]: case for case in plan["cases"]}, {}
        for entry in json.loads(har.read_text())["log"]["entries"]:
            content = entry["response"].get("content", {})
            text = content.get("text", "")
            texts[entry.get("comment")] = base64.b64decode(text).decode("utf-8", "replace") if content.get("encoding") == "base64" else text
        for row in json.loads(report.read_text())["cases"]:
            case = cases.get(row["id"])
            if (not case or row.get("status") not in (400, 422) or "multipart" in case or (case.get("method", "GET"), case["path"]) in done
                    or not any(200 <= code < 400 for code in case.get("expect_status", []))):
                continue
            try:
                said = peek.reason(json.loads(texts.get(row["id"], ""))) or ""
            except ValueError:
                page = peek.Page()
                page.feed(texts.get(row["id"], "")[:200_000])
                said = " ".join([page.title, *page.notices]) or texts.get(row["id"], "")[:300]
            names = [name for pattern in NAMES_MISSING for name in pattern.findall(str(said)) if name.lower() not in NOT_NAMES]
            if names:
                done.add((case.get("method", "GET"), case["path"]))
                yield plan, case, list(dict.fromkeys(names))[:3]


def sent_values(out):
    """{name: [values]} that the runs' requests sent under each query, form and JSON field name."""
    values = {}
    for source in (run.parent / "private" / "plan.json" for run in coverage.reports(out)):
        if not source.is_file():
            continue
        for case in json.loads(source.read_text())["cases"]:
            pairs = parse_qsl(case.get("path", "").partition("?")[2])
            pairs += [(key, value) for body in (case.get("form"), case.get("json")) if isinstance(body, dict) for key, value in body.items()
                      if isinstance(value, (str, int)) and not isinstance(value, bool)]
            for key, value in pairs:
                if "{" not in str(value) and value not in values.setdefault(key, []) and len(values[key]) < 4:
                    values[key].append(value)
    return values


def mends(plan, case, names, number, values, found=None):
    """The refused case again with each field it lacks, valued as the runs sent it elsewhere, else as an id of that name some
    answer held, else `1`: in the query of a GET, in the body of a write."""
    base = {key: item for key, item in case.items() if key in KEPT}
    for count, name in enumerate(names):
        field = name.split(".")[-1]
        shown = [value for kinds in (found or {}).values() for value in kinds.get(field.lower(), [])]
        for letter, value in zip("ab", values.get(field, []) or shown or [1, "dast"]):
            mended = json.loads(json.dumps(base))
            if case.get("method", "GET") == "GET" or not ({"form", "json"} & case.keys()):
                path, mark, query = mended["path"].partition("?")
                mended["path"] = path + "?" + (query + "&" if query else "") + f"{quote(field, safe='')}={quote(str(value), safe='{}')}"
            elif "form" in case:
                mended["form"][field] = value
            elif isinstance(case["json"], dict):
                mended["json"][field] = value
            else:
                continue
            mended.update({"id": f"r{number}-{count}{letter}", "expect_status": case["expect_status"], "after": [case["id"]]})
            yield mended


# A statement a guard refused (a 400 or 422 that names a keyword, a 403) is sent again in the forms its language allows
# around it: a guard that matches the text it was shown lets one of them through, and a success there is a bypass.
SQLISH = re.compile(r"\s*(select|with|insert|update|delete|create|drop|do|load|call|exec|pragma|copy|attach)\b", re.I)
WRAPS = {
    "cte": lambda q: f"WITH dast AS ({q}) SELECT * FROM dast",
    "sub": lambda q: f"SELECT * FROM ({q}) AS dast",
    "union": lambda q: f"SELECT * FROM (SELECT 1) AS dast_a UNION ALL SELECT * FROM ({q}) AS dast_b",
}
# one wrapper, and each wrapper inside another: a parser that checks the top node or one level lets the second through
COMPOSED = {
    **WRAPS,
    **{f"{outer}{inner}": (lambda q, outer=outer, inner=inner: WRAPS[outer](WRAPS[inner](q))) for outer in WRAPS for inner in WRAPS if outer != inner},
    "comment": lambda q: re.sub(r"\s+", "/**/", q.strip()),
    # the keywords only: a path or a name in quotes keeps its letters
    "case": lambda q: re.sub(r"\b[A-Z_]{2,}\b", lambda word: "".join(c.lower() if i % 2 else c for i, c in enumerate(word.group(0))), q),
    "stacked": lambda q: f"SELECT 1; {q}",
    # the statement in each slot of a larger one, not only deeper: an allow-list walker misses node types, not depths
    "ctesetop": lambda q: f"WITH dast AS ({q}) SELECT * FROM dast UNION SELECT * FROM dast",
    "setopcte": lambda q: f"SELECT * FROM (SELECT 1) AS dast_a UNION ALL (WITH dast AS ({q}) SELECT * FROM dast)",
    "setopfirst": lambda q: f"{q} UNION SELECT * FROM ({q}) AS dast",
    "intersect": lambda q: f"SELECT * FROM ({q}) AS dast_a INTERSECT SELECT * FROM ({q}) AS dast_b",
    "scalar": lambda q: f"SELECT ({q}) AS dast",
    "exists": lambda q: f"SELECT 1 AS dast WHERE EXISTS ({q})",
    "having": lambda q: f"SELECT 1 AS dast GROUP BY 1 HAVING EXISTS ({q})",
    "ordered": lambda q: f"SELECT * FROM ({q}) AS dast_a UNION SELECT * FROM ({q}) AS dast_b ORDER BY 1 LIMIT 100",
}


def refused_statements(out):
    """(plan, case, place, key, value) for each refused case (400, 403, 422) that sent a statement, each request once."""
    done = set()
    for report in sorted(fresh(out), key=lambda path: path.stat().st_mtime, reverse=True):
        source = report.parent / "private" / "plan.json"
        if not source.is_file():
            continue
        plan = json.loads(source.read_text())
        cases = {case["id"]: case for case in plan["cases"]}
        for row in json.loads(report.read_text())["cases"]:
            case = cases.get(row["id"])
            if not case or row.get("status") not in (400, 403, 422) or {"witness", "parallel"} & case.keys():
                continue
            for place, key, value in parameters(case):
                if isinstance(value, str) and SQLISH.match(value) and (case["id"], str(key)) not in done and value not in done:
                    done.update({(case["id"], str(key)), value})
                    yield plan, case, row["status"], place, key, value


def composed(plan, case, status, place, key, value, number):
    base = {item: field for item, field in case.items() if item in KEPT}
    for kind, make in COMPOSED.items():
        varied = changed(base, place, key, make(value))
        varied.update({"id": f"c{number}-0-{kind}", "expect_status": sorted({status, *NOT_SUCCESS}), "forbid_text": [SIGNS[-3], SIGNS[-2]], "after": [case["id"]]})
        yield varied


def cut(plan, chosen):
    """plan cut to what the chosen cases need, without the replays the runner writes out itself."""
    bare = [{key: item for key, item in case.items() if key not in ("denied_to", "denied_status")} for case in plan["cases"]]
    return {**dast.only({"target": plan["target"], "cases": bare}, chosen), **({"witnesses": plan["witnesses"]} if "witnesses" in plan else {})}


def accepted(base, cases):
    """True when the runner takes base's cases followed by these."""
    try:
        dast.validate_plan({**base, "cases": base["cases"] + cases}, True, absent="unset")
        return True
    except dast.PlanError:
        return False


ACTED = [PRODUCT, "root:x:0:0", ") gid=", "[boot loader]", *FETCHED]


REFUSING = re.compile(r"error|invalid|denied|not found|permission|not allowed|unauthori|forbidden|fail|does not exist|required|cannot|can't", re.I)


def refused_in_body(text):
    """A success status whose body says no: a JSON error field or success false, or a page whose title or messages say so."""
    try:
        answer = json.loads(text)
        return isinstance(answer, dict) and (bool(answer.get("error") or answer.get("errors")) or answer.get("success") is False)
    except ValueError:
        page = peek.Page()
        try:
            page.feed(text[:500_000])
        except Exception:  # a page the parser cannot read says nothing either way
            return False
        return any(REFUSING.search(said) for said in [page.title, *page.notices])


def ignored(name, case, answers):
    """True when a swap was answered as the request it came from, so the app took no notice of the id; None when that
    answer is not at hand."""
    source = answers.get((case.get("after") or [None])[0])
    if not source or name not in answers:
        return None
    bare = lambda answer: (answer[0], re.sub(r"[A-Za-z0-9_-]{20,}|[0-9]+", "", answer[1]))  # without counts, times and tokens
    return bare(answers[name]) == bare(source)


def differ(one, other):
    """Two answers differ: another status, or bodies whose length apart from digits (an echoed value, a time, a count) is
    further apart than a token or a time could make it."""
    (status, body), (status_other, body_other) = one, other
    length, length_other = len(re.sub(r"[0-9]", "", body)), len(re.sub(r"[0-9]", "", body_other))
    return status != status_other or abs(length - length_other) > max(16, 0.02 * max(length, length_other))


def booleans(cases, answers):
    """Rows for the parameters whose true condition was answered as the original and whose false one otherwise."""
    for name, answer in answers.items():
        match = re.fullmatch(r"(m\d+-\d+)-sqltrue", name or "")
        other = answers.get(f"{match.group(1)}-sqlfalse") if match else None
        source = answers.get((cases.get(name, {}).get("after") or [None])[0])
        if other and source and not differ(answer, source) and differ(answer, other):
            case = cases[name]
            yield {"case": f"{match.group(1)}-boolean", "method": case.get("method", "GET"), "path": case.get("path", "")[:120], "status": other[0],
                   "signal": "acted", "markers": ["the true condition answered as the original, the false one otherwise"], "variant_of": case["after"][0]}


def triage(out):
    """The failed variants and page re-reads under out, strongest first: `acted` when the answer holds what only an interpreter or
    a file read makes (the computed number, the file, the command's output, the markup unescaped), `interpreter` when it
    holds an interpreter's or a stack trace's words, `status` when only the status was off. A parameter whose every kind
    failed on the status alone is marked `breaks on any change`: the app rejects odd input loudly, which is weak evidence.
    Only the markers this script sent are named; nothing of the answers is shown."""
    rows = []
    for report in sorted(coverage.reports(out)):
        har = report.parent / "private" / "traffic.har"
        bodies, answers = {}, {}
        for entry in json.loads(har.read_text())["log"]["entries"] if har.is_file() else []:
            content = entry["response"].get("content", {})
            text = content.get("text", "")
            if content.get("encoding") == "base64":
                text = base64.b64decode(text).decode("utf-8", "replace")
            bodies[entry.get("comment")] = text
            answers[entry.get("comment")] = (entry["response"].get("status"), text)
        plan = report.parent / "private" / "plan.json"
        cases = {case["id"]: case for case in json.loads(plan.read_text())["cases"]} if plan.is_file() else {}
        rows += booleans(cases, answers)
        report_rows = json.loads(report.read_text())["cases"]
        # The write matrix: a marker of another identity on the owner's page read back, or the owner's object gone after its
        # delete, is one row per write and identity; a write none of whose pages showed the owner's own marker is unjudged.
        controls, reported = {}, set()
        for row in report_rows:
            judged = re.fullmatch(r"(w\d+)-([a-h])-r\d*", row["id"])
            if not judged:
                continue
            write = cases.get(f"{judged.group(1)}-{judged.group(2)}", {})
            if judged.group(2) == "a":
                controls.setdefault(judged.group(1), []).append(row.get("state") != "pass")
            elif row.get("state") == "assertion-failed" and judged.group(0).rsplit("-", 1)[0] not in reported:
                reported.add(judged.group(0).rsplit("-", 1)[0])
                who = who_of(write)
                rows.append({"case": row["id"], "method": write.get("method", "GET"), "path": write.get("path", "")[:120], "status": row.get("status"),
                             "signal": "crossed", "markers": [f"as {who}"], "variant_of": write.get("id", "")})
        for number, failed in controls.items():
            if failed and all(failed):
                write = cases.get(f"{number}-a", {})
                rows.append({"case": f"{number}-a-r", "method": write.get("method", "GET"), "path": write.get("path", "")[:120], "status": None,
                             "signal": "unjudged", "markers": ["the owner's own write did not show on the page read back"], "variant_of": write.get("id", "")})
        for row in report_rows:
            name = row["id"]
            if re.fullmatch(r"w\d+-[a-h]-r\d*", name):
                continue
            if row.get("state") != "assertion-failed" or not re.match(r"m\d+-(\d+|h|n)-[a-z]+\Z|[dc]\d+-|seen-|f\d+-\d+-[a-z]+-fire\d\Z|x\d+-\d+-[a-z]+\Z|s\d+-[a-z]+-r\Z", name):
                continue
            body = bodies.get(name, "")
            marks = ([mark for mark in ACTED if mark in body] + (["markup"] if re.search(r"<dast-(?:m\d+-\d+|s\d+)-markup>", body) else [])
                     + (["link"] if any(link in body for link in LINKS) else []))
            words = [word for word in SIGNS if word in body and word not in ACTED]
            case = cases.get(name, {})
            # what the request it came from got as well says nothing about the variant: a page that always names java.lang
            source = bodies.get((case.get("after") or [None])[0])
            if source is not None and not name.startswith(("seen-", "d", "x")) and "-h-" not in name:
                marks, words = [mark for mark in marks if mark not in source or mark == "markup"], [word for word in words if word not in source]
                if not marks and not words and row.get("status") in case.get("expect_status", []):
                    continue
            rows.append({"case": name, "method": case.get("method", "GET"), "path": case.get("path", "")[:120], "status": row.get("status"),
                         "signal": ("acted" if 200 <= (row.get("status") or 0) < 300 else "status") if name[0] in "dc"
                         else ("crossed" if 200 <= (row.get("status") or 0) < 300 and not refused_in_body(body) and not ignored(name, case, answers)
                               else "status") if name.startswith("x")
                         else "acted" if marks or "-h-" in name or "-n-" in name else "interpreter" if words else "status", "markers": marks + words,
                         **({"variant_of": case["after"][0]} if case.get("after") else {})})
    by_parameter = {}
    for row in rows:
        if row["case"].startswith("m"):
            by_parameter.setdefault(row["case"].rsplit("-", 1)[0], []).append(row)
    for group in by_parameter.values():
        if len(group) >= 4 and all(row["signal"] == "status" for row in group):
            for row in group:
                row["signal"] = "breaks on any change"
    # One answer to one kind on many different requests is the app's input filter speaking, not the parameter's handler.
    spread = {}
    for row in rows:
        if re.match(r"m\d+-\d+-[a-z]+\Z", row["case"]) and row["signal"] != "acted":
            spread.setdefault((row["case"].rsplit("-", 1)[1], row["status"], tuple(row["markers"])), set()).add(row.get("variant_of"))
    for row in rows:
        if re.match(r"m\d+-\d+-[a-z]+\Z", row["case"]) and row["signal"] != "acted" and len(spread[(row["case"].rsplit("-", 1)[1], row["status"], tuple(row["markers"]))]) >= 5:
            row["signal"] = "app-wide answer"
    rank = {"acted": 0, "crossed": 1, "interpreter": 2, "status": 3, "app-wide answer": 4, "breaks on any change": 5, "unjudged": 6}
    return sorted(rows, key=lambda row: (rank[row["signal"]], row["case"]))


def who_of(case):
    """The identity a matrix case asks as, for a report: its session, its credential variables, or the value its
    credential header takes; anonymous when it carries none."""
    if case.get("session"):
        return re.sub(r"\Amx\d+[b-h]-", "", case["session"])
    names = sorted(value for key, value in case.get("headers_env", {}).items() if key.lower() in AUTH)
    names += sorted(name for key, value in case.get("headers", {}).items() if key.lower() in AUTH for name in dast.REFERENCE.findall(str(value)))
    return "+".join(names) or "anonymous"


def took_effect(out):
    """The writes the write matrix proved each identity's own request made: the owner's marked write showed on a page it
    read back (`w<n>-a-r…` passed). One row per method, path and identity, to set against what that identity's role may do:
    a write that took effect for a role that may only read is a broken access check with its proof."""
    rows, seen = [], set()
    for report in sorted(coverage.reports(out)):
        plan = report.parent / "private" / "plan.json"
        cases = {case["id"]: case for case in json.loads(plan.read_text())["cases"]} if plan.is_file() else {}
        for row in json.loads(report.read_text())["cases"]:
            found = re.fullmatch(r"(w\d+)-a-r\d*", row["id"])
            write = cases.get(f"{found.group(1)}-a", {}) if found else {}
            if not found or row.get("state") != "pass" or not write:
                continue
            key = (write.get("method", "GET"), write["path"][:120], who_of(write))
            if key not in seen:
                seen.add(key)
                rows.append({"method": key[0], "path": key[1], "as": key[2], "case": row["id"]})
    return rows


class Forms(HTMLParser):
    """The forms of a page: method, action and each field's name, type and the value the page filled in."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.select = [], None

    def handle_starttag(self, tag, attrs):
        a = {key: value or "" for key, value in attrs}
        if tag == "form":
            self.forms.append({"method": (a.get("method") or "get").lower(), "action": a.get("action", ""), "fields": {}})
        elif tag in ("input", "select", "textarea") and a.get("name") and self.forms:
            kind = a.get("type", "text").lower() if tag == "input" else tag
            if kind in ("radio", "checkbox") and "checked" not in a and a["name"] in self.forms[-1]["fields"]:
                return
            self.forms[-1]["fields"][a["name"]] = (kind, a.get("value", "on" if kind in ("radio", "checkbox") else None))
            self.select = a["name"] if tag == "select" else None
        elif tag == "option" and self.select and self.forms and self.forms[-1]["fields"][self.select][1] is None:
            self.forms[-1]["fields"][self.select] = ("select", a.get("value"))

    def handle_endtag(self, tag):
        if tag == "select":
            self.select = None


FILLS = {"email": "dast-{run}@example.test", "number": "1", "range": "1", "url": "https://example.test/", "date": "2026-01-02",
         "datetime-local": "2026-01-02T10:00", "time": "10:00", "month": "2026-01", "week": "2026-W01", "tel": "5550100", "color": "#123456"}
FORMS = 250


def form_cases(case, text, status, number):
    """For one page that answered with success, a copy of it that takes the values the page fills in (a hidden field, a
    select's first option, a checked box) and each form of the app's own origin sent with them and a plain value in every
    other field, as the same identity. What the page fills in comes from the page at run time, so a form token is fresh; an
    empty one is sent empty, and one a later request cannot carry is left out."""
    page = Forms()
    try:
        page.feed(text)
    except Exception:  # a page the parser gives up on still gives the forms it had read
        pass
    copy = {**{key: item for key, item in case.items() if key in KEPT}, "id": f"g{number}-page", "expect_status": [status]}
    takes, sends = {}, []
    for index, form in enumerate(page.forms[:8]):
        action = form["action"].strip() or case["path"]
        if (URL.match(action) or action.startswith(("//", "#", "javascript:")) or ENDS.search(action)
                or any(kind == "password" for kind, _ in form["fields"].values())):
            continue
        if not action.startswith("/"):
            action = case["path"].split("?")[0].rsplit("/", 1)[0] + "/" + action.removeprefix("./")
        values = {}
        for name, (kind, filled) in form["fields"].items():
            if not dast.PART.fullmatch(name) or kind in ("file", "submit", "button", "image", "reset"):
                continue
            if kind not in ("hidden", "select", "radio", "checkbox", "textarea") and filled:
                # what the page filled in is sent as it is, as a browser does: a profile form keeps the account's name
                if len(filled) <= 200 and "\n" not in filled:
                    values[name] = filled
                continue
            if kind in ("hidden", "select", "radio", "checkbox") and filled is not None:
                if filled == "":
                    values[name] = ""
                elif dast.TAKEN.fullmatch(filled):
                    slot = f"g{number}f{len(takes)}"
                    tag = "select" if kind == "select" else "input"
                    pattern = (rf"(?s)<select[^>]*\bname=[\"']{re.escape(name)}[\"'][^>]*>.*?<option[^>]*\bvalue=[\"']([^\"']+)[\"']" if tag == "select"
                               else rf"<input(?=[^>]*\bname=[\"']{re.escape(name)}[\"'])[^>]*\bvalue=[\"']([^\"']+)[\"']")
                    if len(pattern) <= 256:
                        takes[slot] = {"body": pattern}
                        values[name] = "{" + slot + "}"
            elif kind not in ("hidden", "select", "radio", "checkbox"):
                values[name] = FILLS.get(kind, "dast-{run}")
        if not values:
            continue
        sent = {"id": f"g{number}-{index}", **({"session": case["session"]} if "session" in case else {}),
                **{key: case[key] for key in ("headers", "headers_env") if key in case},
                "requires": [copy["id"]], "expect_status": [200, 201, 202, 204, 301, 302, 303]}
        if form["method"] == "post":
            sent.update({"method": "POST", "path": action, "form": values})
        else:
            sent["path"] = action.split("?")[0] + "?" + "&".join(f"{quote(name, safe='')}={quote(value, safe='{}@')}" for name, value in values.items())
        sends.append(sent)
    if takes:
        copy["take"] = takes
    return ([copy] + sends) if sends else []


def form_plans(out, where):
    """Plans that send the forms each identity was shown, one pass over every run under the out folder."""
    plans, pages, made, seen = [], 0, 0, set()
    for report in sorted(coverage.reports(out)):
        source = report.parent / "private" / "plan.json"
        if not source.is_file():
            continue
        plan = json.loads(source.read_text())
        cases = {case["id"]: case for case in plan["cases"]}
        bodies = html_bodies(report)
        chosen, extra = [], []
        for row in json.loads(report.read_text())["cases"]:
            case = cases.get(row["id"])
            if (made >= FORMS or not case or row.get("state") != "pass" or not 200 <= row.get("status", 0) < 300 or case.get("method", "GET") != "GET"
                    or row["id"] not in bodies or {"witness", "parallel", "session_token"} & case.keys()):
                continue
            made_here = form_cases(case, bodies[row["id"]], row["status"], len(seen))
            sends = made_here[1:]
            shapes = [(case.get("session"), item.get("method", "GET"), item["path"].split("?")[0], tuple(sorted(item.get("form", {})))) for item in sends]
            if not sends or all(shape in seen for shape in shapes):
                continue
            seen.update(shapes)
            needs = case.get("requires", [])
            base = cut(plan, chosen + needs)
            if extra and len(base["cases"]) + len(extra) + len(made_here) > dast.LOCAL_CASES:
                plans.append(write_forms(where, cut(plan, chosen), extra))
                chosen, extra = [], []
                base = cut(plan, needs)
            if accepted(base, extra + made_here):
                chosen, extra = chosen + [item for item in needs if item not in chosen], extra + made_here
                pages, made = pages + 1, made + len(sends)
        if extra:
            plans.append(write_forms(where, cut(plan, chosen), extra))
    return plans, pages, made


def write_forms(where, whole, extra):
    name = where / f"forms-{len(list(where.glob('forms-*.json'))) + 1:02}.json"
    name.write_text(json.dumps({**whole, "cases": whole["cases"] + extra}, indent=1))
    return str(name)


# The write matrix. Each write an identity made that worked is sent again by every other identity the runs signed in as, and
# without a sign-in, each with a marker of its own in a field the owner's page showed, and the owner then reads that page:
# the marker there means the other identity's write changed the owner's object. A redirect or a 200 that refused says
# nothing; what the owner reads back decides. A delete of an object the plan made is judged by the owner's read of it, which
# must still answer 200. The owner's own write with a marker of its own comes last: when the owner's page does not show it,
# the read-back proves nothing and the write is counted as unjudged.
AUTH = ("authorization", "cookie", "x-api-key", "private-token")
CSRF = re.compile(r"csrf|xsrf|token|authenticity|nonce|verif", re.I)
DELETES = re.compile(r"/(?:delete|remove|destroy)\b", re.I)
SKIP = re.compile(r"(?:[mdcxfrws]\d+-|sw\d+-|sr\d+-|st\d+-|seen-|mx\d+-)")
OTHERS = 5  # identities a write is sent again as, anonymous included
MATRIX = 150  # writes, those whose path names settings, members, roles, keys and the like first
WEIGHTY = re.compile(r"setting|admin|permission|role|member|collaborat|team|token|key|hook|protect|grant|access|owner|transfer|visib|share|delete|remove", re.I)
ANY_STATUS = sorted({200, 201, 202, 204, 301, 302, 303, 307, 308, *REFUSALS, 500, 502, 503})


def entries_of(report):
    """(case id, method, status, headers, text, path and query sent) of a run's HAR, in the order sent."""
    har = report.parent / "private" / "traffic.har"
    for entry in json.loads(har.read_text())["log"]["entries"] if har.is_file() else []:
        content = entry["response"].get("content", {})
        text = content.get("text", "")
        if content.get("encoding") == "base64":
            text = base64.b64decode(text).decode("utf-8", "replace")
        yield (entry.get("comment"), entry["request"]["method"], entry["response"].get("status"),
               [(item["name"], item["value"]) for item in entry["response"].get("headers", [])], text,
               urlsplit(entry["request"]["url"]).path + ("?" + urlsplit(entry["request"]["url"]).query if urlsplit(entry["request"]["url"]).query else ""))


def renamed(cases, prefix):
    """Cases taken from another plan under ids, sessions and taken names of their own, so they sit beside a plan's own."""
    slots = {name for case in cases for name in case.get("take", {})}
    ids = {case["id"]: f"{prefix}-{case['id']}"[:64].rstrip("-") for case in cases}
    text = json.dumps(cases)
    for name in sorted(slots, key=len, reverse=True):
        text = text.replace("{" + name + "}", "{" + f"{prefix.replace('-', '_')}_{name}"[:32] + "}")
    out = []
    for case in json.loads(text):
        case["id"] = ids[case["id"]]
        if "session" in case:
            case["session"] = f"{prefix}-{case['session']}"[:64]
        if "take" in case:
            case["take"] = {f"{prefix.replace('-', '_')}_{name}"[:32]: where for name, where in case["take"].items()}
        for field in ("requires", "after"):
            if field in case:
                case[field] = [ids.get(name, name) for name in case[field]]
        for field in ("same_as", "like"):
            if field in case:
                case[field] = ids.get(case[field], case[field])
        out.append(case)
    return out


READS_BACK = 3  # pages the owner reads back after each other identity's write
TEXTY = re.compile(r"name|title|desc|body|content|comment|note|label|summary|message|text|subject|display|website|location|bio|about", re.I)
MAKES = re.compile(r"/(?:create|add|new|delete|remove|insert|make|upload|import)[^/]*\Z", re.I)
VERBS = re.compile(r"/(?:edit|update|save|settings|rename|change)\Z", re.I)


def located(case, entry):
    """Where a write redirected, with the values its path took written as the names it took them by."""
    _, _, status, headers, _, path = entry
    path = path.split("?")[0]
    where = next((value for key, value in headers if key.lower() == "location"), "") if 300 <= (status or 0) < 400 else ""
    where = urlsplit(where).path if where else ""
    template = case["path"].split("?")[0].split("/")
    if not where or len(template) != len(path.split("/")):
        return where or None
    names = {value: part for part, value in zip(template, path.split("/")) if dast.WHOLE.match(part) and value}
    return "/".join(names.get(part, part) for part in where.split("/"))


def as_identity(case, session, headers):
    """The case as another identity asks it: its own credentials, or none."""
    varied = {key: item for key, item in case.items() if key in KEPT and key != "session"}
    plain = {key: item for key, item in varied.pop("headers", {}).items() if key.lower() not in AUTH and key.lower() not in {name.lower() for name in headers}}
    if plain:
        varied["headers"] = plain
    rest = {key: item for key, item in varied.pop("headers_env", {}).items() if key.lower() not in AUTH}
    if rest or headers:
        varied["headers_env"] = {**rest, **headers}
    if session:
        varied["session"] = session
    return varied


def marked(case, place, key, template, marker):
    """The case with its shown field carrying the marker."""
    value = template.replace("{run}", marker + "{run}") if "{run}" in template else template + marker + "{run}"
    return changed(case, place, key, value)


def sign_ins(plan):
    """The id of each session's sign-in: its first write or token request, else its first case."""
    found, first = {}, {}
    for case in plan["cases"]:
        if "session" in case:
            first.setdefault(case["session"], case["id"])
            if case.get("method", "GET") != "GET" or "session_token" in case:
                found.setdefault(case["session"], case["id"])
    return {found.get(session, name) for session, name in first.items()}


def gather(out):
    """Every run under out, oldest first, as (plan, cases by id, rows by id, HAR entries, run tag); the identities a request
    may be sent as, by name; the pages each identity got (path, text), and the paths each identity asked, as sent."""
    runs, people, pages, asked = [], {}, {}, {}
    for report in sorted(coverage.reports(out), key=lambda path: path.stat().st_mtime):
        source = report.parent / "private" / "plan.json"
        if not source.is_file():
            continue
        plan, told = json.loads(source.read_text()), json.loads(report.read_text())
        cases, rows = {case["id"]: case for case in plan["cases"]}, {row["id"]: row for row in told["cases"]}
        sent = list(entries_of(report))
        runs.append((plan, cases, rows, sent, told.get("run_tag", "")))
        # An identity another write may be sent as: a credential a case carried, or a session whose sign-in was followed by a
        # page that answered 200 (a sign-in a plan expected to fail leaves nothing after it).
        # A session's sign-in is its first write or token request (a form app's session opens with the sign-in page, a GET),
        # else its first case: what is taken over is that case and what it needs.
        first, used, signin = {}, set(), {}
        for case in plan["cases"]:
            if "session" in case and case["session"] not in signin and (case.get("method", "GET") != "GET" or "session_token" in case):
                signin[case["session"]] = case["id"]
            if "session" in case and case["session"] not in first:
                first[case["session"]] = case["id"]
            elif ("session" in case and case.get("method", "GET") == "GET" and rows.get(case["id"], {}).get("state") == "pass"
                  and rows[case["id"]].get("status") == 200):
                used.add(case["session"])
        for case in plan["cases"]:
            if SKIP.match(case["id"]) or rows.get(case["id"], {}).get("state") != "pass":
                continue
            who = identity(plan, case)
            own = {key: item for key, item in case.get("headers_env", {}).items() if key.lower() in AUTH}
            if who in people or who == "anonymous":
                continue
            if own:
                people[who] = ("headers", own)
            elif case.get("session") in used and signin.get(case["session"], first.get(case["session"])) == case["id"]:
                people[who] = ("session", plan, case["id"])
        for name, method, status, _, text, path in sent:
            case = cases.get(name)
            if case and method == "GET":
                asked.setdefault(identity(plan, case), set()).add(path)
            if case and method == "GET" and status == 200 and "{" not in case["path"] and not SKIP.match(name):
                pages.setdefault(identity(plan, case), []).append((case["path"], text))
    people = {who: spec for who, spec in people.items() if spec}
    return runs, people, pages, asked


# The crawl. A run asks the pages its plans name; the pages an identity reaches only by following links (an object's
# other tabs, a settings page under a menu, the form behind them) are never asked, and their forms never sent. Each step
# reads every HTML page each identity got, takes the links to its own origin that it has not asked yet, and asks them as
# that identity: a sign-in taken over from its own plan, its credential, or none. Never a sign-out, a link whose words
# say it deletes or changes something, a static file or another host.
STATIC = re.compile(r"\.(?:css|less|scss|js|mjs|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|mp4|zip|gz|tgz|pdf)\Z", re.I)
RISKY = re.compile(r"(?:\A|[/_.?&=-])(?:delete|remove|destroy|drop|purge|kill|disable|enable|toggle|revoke|reset|uninstall|truncate|clear|"
                   r"approve|reject|cancel|restart|shutdown|execute|run|leave|archive|transfer|unlink|unwatch|unstar)(?:[/_.?&=-]|\Z)", re.I)
CRAWL, CRAWLED = 90, 400  # pages one identity asks in one step, and in all
SEEN = sorted({200, 201, 204, 301, 302, 303, 304, 307, 308, 400, 401, 403, 404, 405, 410, 500, 502, 503})


def crawl_plans(out, where):
    """Plans that ask, as each identity, the links its pages showed that it has not asked yet; (plans, pages)."""
    runs, people, _, _ = gather(out)
    links, asked, crawled = {}, {}, Counter()
    for plan, cases, rows, sent, tag in runs:
        for name, method, status, headers, text, path in sent:
            case = cases.get(name)
            if not case or method != "GET":
                continue
            who = (identity(plan, case), plan["target"])
            asked.setdefault(who, set()).add(path)
            crawled[who] += bool(re.match(r"k\d+-\d+\Z", name))
            kind = next((value for key, value in headers if key.lower() == "content-type"), "")
            if status != 200 or "html" not in kind:
                continue
            for href in HREF.findall(text):
                link = urljoin(path, html.unescape(href)).split("#")[0]
                bare = link.split("?")[0]
                if (link.startswith("/") and not link.startswith("//") and not STATIC.search(bare) and not RISKY.search(link) and "&" not in bare
                        and not ENDS.search(link) and "{" not in link and len(link) <= 512):
                    links.setdefault(who, []).append(link)
    plans = []
    for (who, target), found in sorted(links.items()):
        spec = people.get(who) if who != "anonymous" else ("anonymous",)
        if not spec or crawled[(who, target)] >= CRAWLED:
            continue
        fresh_links = [link for link in dict.fromkeys(found) if link not in asked.get((who, target), set())][:CRAWL]
        if not fresh_links:
            continue
        number = len(plans)
        asked_as = as_who(spec, target, f"k{number}")
        if not asked_as:
            continue
        chain, session, headers, sign_in = asked_as
        base = {"target": target, "cases": chain}
        cases = []
        for index, link in enumerate(fresh_links):
            case = asking({"id": f"k{number}-{index}", "path": link, "expect_status": SEEN}, session, headers, sign_in)
            if accepted(base, cases + [case]):
                cases.append(case)
        if cases:
            name = where / f"crawl-{number + 1:02}.json"
            name.write_text(json.dumps({"target": target, "cases": chain + cases}, indent=1))
            plans.append(str(name))
    return plans, sum(len(json.loads(Path(name).read_text())["cases"]) for name in plans)


# The stored-value sweep. A value one identity stores is often shown somewhere else: on an admin's list, another user's
# page, a report's preview. `--sweep` sends each write again with a token of its own in each text field (`sw<n>f<k>` and the
# run's tag); `--sweep-read` reads, as each identity, every page it got; `--stored` finds the tokens on those pages and, for
# each field and each page and identity it showed to, sends the field again with each kind of value and reads that page
# as that identity (`s<m>-<kind>-r`), which must not show what the value would make.
TOKEN = re.compile(r"sw(\d+)f(\d+)[0-9a-f]{6}")
SWEEP, SWEEP_READS, STORED = 120, 150, 120  # writes given tokens, pages each identity reads, and places a token showed
SWEEP_ALL = 900  # pages read in all, across identities
STORED_KINDS = ("markup", "scheme", "expr", "concat", "path", "quote", "cmd")


def as_who(spec, target, prefix):
    """(chain of cases, session, credential headers) for asking as an identity, or None when it cannot be asked there."""
    if spec[0] == "anonymous":
        return [], None, {}, None
    if spec[0] == "headers":
        return [], None, spec[1], None
    source, first = spec[1], spec[2]
    if source["target"] != target:
        return None
    whole = cut(source, [first])["cases"]
    chain = renamed(whole, prefix)
    signed = chain[[item["id"] for item in whole].index(first)]
    return chain, signed["session"], {}, signed["id"]


def asking(case, session, headers, sign_in=None):
    """case as the identity: its session or its credential. A case of a session requires its sign-in, so that a plan cut
    from it later (a form found on the page) signs in first."""
    return {**case, **({"session": session} if session else {}), **({"headers_env": headers} if headers else {}),
            **({"requires": [sign_in, *case.get("requires", [])]} if sign_in else {})}


def sweep_plans(out, where):
    """Plans that send each write again with a token in each text field; (plans, writes)."""
    runs, _, _, _ = gather(out)
    groups, seen, number = [], set(), 0
    for plan, cases, rows, sent, tag in reversed(runs):
        chosen = []
        for name, method, status, _, _, _ in sent:
            case, row = cases.get(name), rows.get(name, {})
            if (not case or method == "GET" or SKIP.match(name) or row.get("state") != "pass" or not 200 <= (status or 0) < 400
                    or {"witness", "parallel", "session_token", "multipart", "raw"} & case.keys() or signs_in(plan, case) or name in sign_ins(plan)
                    or ENDS.search(case["path"]) or DELETES.search(case["path"]) or method == "DELETE"):
                continue
            shape = (method, re.sub(r"/[0-9]+(?=/|$)|\{[a-z][a-z0-9_]*\}", "/x", case["path"].split("?")[0]), tuple(sorted(case.get("form", {}))),
                     tuple(sorted(case.get("json", {}) if isinstance(case.get("json"), dict) else [])))
            own = signed_in_as(plan, case)
            fields = [(place, key) for place, key, value in parameters(case) if place in ("form", "json", "query") and isinstance(value, str)
                      and not (isinstance(key, str) and CSRF.search(key)) and not dast.WHOLE.match(value) and value not in own
                      and not (ACCOUNT_PAGE.search(case["path"]) and ACCOUNT_FIELD.fullmatch(str(key)))
                      and ("{run}" in value or TEXTY.search(str(key if isinstance(key, str) else key[-1])))]
            if shape in seen or not fields or number >= SWEEP:
                continue
            seen.add(shape)
            marked_case = {key: item for key, item in case.items() if key in KEPT}
            for k, (place, key) in enumerate(fields[:9]):
                marked_case = changed(marked_case, place, key, f"sw{number}f{k}{{run}}")
            chosen.append((case, {**marked_case, "id": f"sw{number}-0", "expect_status": ANY_STATUS, "after": [case["id"]]}))
            number += 1
        if chosen:
            groups.append((plan, chosen))
    plans = []
    for plan, chosen in groups:
        while chosen:
            take, chosen = chosen[:30], chosen[30:]
            base = cut(plan, [case["id"] for case, _ in take])
            extra = [item for _, item in take if accepted(base, [item])]
            if extra:
                name = where / f"sweep-{len(plans) + 1:02}.json"
                name.write_text(json.dumps({**base, "cases": base["cases"] + extra}, indent=1))
                plans.append(str(name))
    return plans, number


def sweep_read_plans(out, where):
    """Plans that read, as each identity, every page it got; (plans, pages)."""
    runs, people, _, _ = gather(out)
    got = {}
    for plan, cases, rows, sent, tag in runs:
        for name, method, status, headers, text, path in sent:
            case = cases.get(name)
            kind = next((value for key, value in headers if key.lower() == "content-type"), "")
            if (case and method == "GET" and status == 200 and "html" in kind and not re.match(r"sr\d+-", name)
                    and not RISKY.search(path) and not ENDS.search(path) and not STATIC.search(path.split("?")[0])):
                got.setdefault((identity(plan, case), plan["target"]), []).append(path)
    plans = []
    total = 0
    for (who, target), paths in sorted(got.items(), key=lambda item: -len(set(item[1]))):  # the identities that got the most pages first
        spec = ("anonymous",) if who == "anonymous" else people.get(who)
        if total >= SWEEP_ALL:
            break
        asked_as = as_who(spec, target, f"sr{len(plans)}") if spec else None
        if not asked_as:
            continue
        chain, session, headers, sign_in = asked_as
        number, cases = len(plans), []
        for index, path in enumerate(list(dict.fromkeys(paths))[:min(SWEEP_READS, SWEEP_ALL - total)]):
            case = asking({"id": f"sr{number}-{index}", "path": path, "expect_status": SEEN}, session, headers, sign_in)
            if accepted({"target": target, "cases": chain}, cases + [case]):
                cases.append(case)
        total += len(cases)
        for start in range(0, len(cases), dast.LOCAL_CASES - len(chain) - 1):
            name = where / f"read-{len(plans) + 1:02}.json"
            name.write_text(json.dumps({"target": target, "cases": chain + cases[start:start + dast.LOCAL_CASES - len(chain) - 1]}, indent=1))
            plans.append(str(name))
    return plans, sum(1 for name in plans for case in json.loads(Path(name).read_text())["cases"] if case["id"].startswith("sr"))


def stored_plans(out, where):
    """Plans that send each field whose token showed on a page again with each kind of value, and read that page as the
    identity it showed to; (plans, places)."""
    runs, people, _, _ = gather(out)
    writes, places = {}, {}
    for plan, cases, rows, sent, tag in runs:
        for case in plan["cases"]:
            found = re.fullmatch(r"sw(\d+)-0", case["id"])
            if found:
                writes[int(found.group(1))] = (plan, case)
    for plan, cases, rows, sent, tag in runs:
        for name, method, status, _, text, path in sent:
            case = cases.get(name)
            if not case or method != "GET" or status != 200:
                continue
            for n, k in {(int(a), int(b)) for a, b in TOKEN.findall(text)}:
                if n in writes:
                    places.setdefault((n, k, path, identity(plan, case), plan["target"]), case)
    plans = []
    order = sorted(places, key=lambda place: place[3] == identity(*writes[place[0]]))  # another identity's page first
    for m, (n, k, path, who, target) in enumerate(order[:STORED]):
        plan, write = writes[n]
        field = next(((place, key, value) for place, key, value in parameters(write) if value == f"sw{n}f{k}{{run}}"), None)
        reader = places[(n, k, path, who, target)]
        if not field or plan["target"] != target:
            continue
        base = cut(plan, [write["id"]])
        if who == identity(plan, write):
            sign_in = None
            chain, session, headers = [], reader.get("session") if reader.get("session") in {item.get("session") for item in base["cases"]} else write.get("session"), {}
            headers = {key: item for key, item in write.get("headers_env", {}).items() if key.lower() in AUTH}
        else:
            spec = ("anonymous",) if who == "anonymous" else people.get(who)
            asked_as = as_who(spec, target, f"st{m}") if spec else None
            if not asked_as:
                continue
            chain, session, headers, sign_in = asked_as
        cases = list(chain)
        for kind in STORED_KINDS:
            tag = f"s{m}-{kind}"
            make, words = KINDS[kind]
            cases.append({**changed({key: item for key, item in write.items() if key in KEPT}, field[0], field[1], make("dast", tag)),
                          "id": tag, "expect_status": ANY_STATUS})
            cases.append(asking({"id": f"{tag}-r", "path": path, "expect_status": [200], "forbid_text": words(tag), "after": [tag]}, session, headers, sign_in))
        if accepted(base, cases):
            name = where / f"stored-{len(plans) + 1:02}.json"
            name.write_text(json.dumps({**base, "cases": base["cases"] + cases}, indent=1))
            plans.append(str(name))
    return plans, len(places)


def matrix_plans(out, where):
    """Plans that send each write again as each other identity; (plans, writes, counts)."""
    runs, people, pages, _ = gather(out)
    writes, seen, counts = [], set(), Counter()
    for plan, cases, rows, sent, tag in reversed(runs):
        order = [name for name, *_ in sent]
        made = {name for case in plan["cases"] if case.get("method", "GET") != "GET" for name in case.get("take", {})}
        for name, method, status, headers, _, _ in sent:
            case, row = cases.get(name), rows.get(name, {})
            if (not case or method == "GET" or SKIP.match(name) or row.get("state") != "pass" or not 200 <= (status or 0) < 400
                    or {"witness", "parallel", "session_token", "multipart"} & case.keys() or signs_in(plan, case) or name in sign_ins(plan)):
                continue
            removes = method == "DELETE" or bool(DELETES.search(case["path"]))
            # a write to the identity's own account sent as another changes only that one's own account, and renames it
            if not removes and (ENDS.search(case["path"]) or ACCOUNT_PAGE.search(case["path"].split("?")[0]) and "{" not in case["path"].split("?")[0]):
                continue
            shape = (method, re.sub(r"/[0-9]+(?=/|$)|\{[a-z][a-z0-9_]*\}", "/x", case["path"].split("?")[0]),
                     tuple(sorted(case.get("form", {}))), tuple(sorted(case.get("json", {}) if isinstance(case.get("json"), dict) else [])))
            if shape in seen:
                continue
            seen.add(shape)
            owner = identity(plan, case)
            if removes:
                target = case["path"].split("?")[0] if method == "DELETE" else DELETES.split(case["path"].split("?")[0])[0]
                if not made & set(dast.REFERENCE.findall(target)) or target.count("/") < 2:
                    counts["delete of an object the plan did not make"] += 1
                    continue
                read = {key: item for key, item in case.items() if key in ("session", "headers", "headers_env")}
                writes.append((plan, case, owner, [{**read, "id": "back-0", "path": target}], []))
                continue
            later = [(cases[other], text) for other, other_method, other_status, _, text, _ in sent[order.index(name) + 1:]
                     if other in cases and other_method == "GET" and other_status == 200 and identity(plan, cases[other]) == owner]
            fields, pages_back = [], []
            for place, key, value in parameters(case):
                if not isinstance(value, str) or place == "nested" or (isinstance(key, str) and CSRF.search(key)):
                    continue
                shown = value.replace("{run}", tag)
                if len(shown) < 5 or "{" in shown or not re.search(r"[A-Za-z]", shown):
                    continue
                page = next((page for page, text in later if shown in text or html.escape(shown) in text), None)
                if page and not pages_back:
                    fields, pages_back = [(place, key, value)], [page]
                elif "{run}" in value or TEXTY.search(str(key)):
                    fields.append((place, key, value))
            # Where the write's value is not seen in the run, the pages it most likely shows on: the page its form and token
            # came from (a settings form shows what it saved), the object's own path, and where the write redirected. The
            # owner's own marked write decides whether one of them shows it; a page that does not judges nothing.
            if fields and len(pages_back) < READS_BACK:
                own = {key: item for key, item in case.items() if key in ("session", "headers", "headers_env")}
                slots = dast.REFERENCE.findall(json.dumps({key: case.get(key) for key in ("form", "json", "headers")}))
                guesses = [item["path"] for item in plan["cases"] if item.get("method", "GET") == "GET" and set(item.get("take", {})) & set(slots)]
                path = case["path"].split("?")[0]
                # a form page posts to itself: its own path read is the page, unless the path's last word makes or removes something
                guesses += [path if not MAKES.search(path) else None, VERBS.sub("", path) if VERBS.search(path) else None, located(case, sent[order.index(name)])]
                for guess in guesses:
                    if guess and guess.startswith("/") and guess not in [item["path"] for item in pages_back] and len(pages_back) < READS_BACK:
                        pages_back.append({**own, "id": f"back-{len(pages_back)}", "path": guess})
            if not fields or not pages_back:
                counts["write with no field or page to read it back on"] += 1
                continue
            writes.append((plan, case, owner, pages_back, fields))
    writes.sort(key=lambda item: not WEIGHTY.search(item[1]["path"]))
    counts["left out past the cap"] += max(0, len(writes) - MATRIX)
    writes = writes[:MATRIX]
    plans = []

    def save(cases):
        name = where / f"matrix-{len(plans) + 1:02}.json"
        name.write_text(json.dumps({**{key: item for key, item in base_of.items() if key != "cases"}, "cases": cases}, indent=1))
        plans.append(str(name))

    for number, (plan, case, owner, back, fields) in enumerate(writes):
        others = [who for who in sorted(people) if who != owner][:OTHERS - 1] + ["anonymous"]
        recorded = [page["id"] for page in back if page["id"] in {item["id"] for item in plan["cases"]}] if fields else []
        base_of = cut(plan, [case["id"], *recorded])
        if not fields:  # the owner's own delete stays out: the object must be there when the other identity asks
            base_of["cases"] = [item for item in base_of["cases"] if item["id"] != case["id"]]
        groups = [others] if fields else [[who] for who in others]

        def reads(suffix, after, check):
            return [{**{key: item for key, item in page.items() if key in KEPT}, "id": f"w{number}-{suffix}{k}", "after": [after], **check}
                    for k, page in enumerate(back)]

        for group in groups:
            cases = list(base_of["cases"])
            if not fields:
                cases.append({**{key: item for key, item in back[0].items() if key in KEPT}, "id": f"w{number}-r0", "expect_status": [200],
                              **({"requires": case["requires"][:1]} if case.get("requires") else {})})
            for letter, who in zip("bcdefgh", group):
                session, headers = None, {}
                if who != "anonymous":
                    spec = people[who]
                    if spec[0] == "headers":
                        headers = spec[1]
                    else:
                        _, source, first = spec
                        chain = renamed(cut(source, [first])["cases"], f"mx{number}{letter}")
                        cases += chain
                        session = chain[[item["id"] for item in cut(source, [first])["cases"]].index(first)]["session"]
                varied = as_identity(case, session, headers)
                text = json.dumps(varied)
                for slot in sorted({name for key, item in list(varied.get("form", {}).items()) + list(varied.get("headers", {}).items())
                                    if CSRF.search(key) for name in dast.REFERENCE.findall(str(item))}):
                    taker = next((item for item in plan["cases"] if slot in item.get("take", {})), None)
                    where_from = (taker or {}).get("take", {}).get(slot, {})
                    if who == "anonymous" or not isinstance(where_from, dict) or "body" not in where_from:
                        continue
                    path = next((path for path, body in pages.get(who, []) if re.search(where_from["body"], body)), taker["path"])
                    mine = f"t{number}{letter}_{slot}"[:32]
                    cases.append({"id": f"w{number}-{letter}-t-{slot}"[:64], "path": path, "session": session, "take": {mine: where_from}, "expect_status": [200]})
                    text = text.replace("{" + slot + "}", "{" + mine + "}")
                varied = json.loads(text)
                for field in fields:
                    varied = marked(varied, *field, f"mx{number}{letter}")
                cases.append({**varied, "id": f"w{number}-{letter}", "expect_status": ANY_STATUS, "after": [cases[-1]["id"]]})
                if fields:
                    cases += reads(f"{letter}-r", f"w{number}-{letter}", {"expect_status": ANY_STATUS, "forbid_text": [f"mx{number}{letter}{{run}}"]})
                else:
                    cases += [{**read, "requires": [f"w{number}-r0"], "expect_status": [200]} for read in reads(f"{letter}-r", f"w{number}-{letter}", {})]
            if fields:
                own = {key: item for key, item in case.items() if key in KEPT}
                for field in fields:
                    own = marked(own, *field, f"mx{number}a")
                cases.append({**own, "id": f"w{number}-a", "expect_status": ANY_STATUS, "after": [cases[-1]["id"]]})
                cases += reads("a-r", f"w{number}-a", {"expect_status": ANY_STATUS, "expect_text": [f"mx{number}a{{run}}"]})
            cases = [{key: item for key, item in item.items() if item is not None} for item in cases]
            if accepted({**{key: item for key, item in base_of.items() if key != "cases"}, "cases": []}, cases):
                save(cases)
            else:
                counts["plan the runner refused"] += 1
    return plans, len(writes), dict(counts)


def main(argv):
    if len(argv) == 3 and argv[1] == "--triage":
        found = triage(argv[2])
        counts = {signal: sum(row["signal"] == signal for row in found) for signal in ("acted", "crossed", "interpreter", "status", "app-wide answer", "breaks on any change", "unjudged")}
        effects = took_effect(argv[2])
        print(json.dumps({"counts": counts, "first": [row for row in found if row["signal"] in ("acted", "crossed", "interpreter", "status")][:40],
                          **({"took_effect": effects[:80]} if effects else {})}, indent=1))
        return 0
    for flag, make in (("--sweep", sweep_plans), ("--sweep-read", sweep_read_plans), ("--stored", stored_plans)):
        if len(argv) == 4 and argv[1] == flag:
            where = Path(argv[3])
            where.mkdir(parents=True, exist_ok=True)
            plans, count = make(argv[2], where)
            print(json.dumps({"plans": plans, {"--sweep": "writes", "--sweep-read": "pages", "--stored": "places"}[flag]: count}))
            return 0 if plans else 2
    if len(argv) == 4 and argv[1] == "--crawl":
        where = Path(argv[3])
        where.mkdir(parents=True, exist_ok=True)
        plans, pages = crawl_plans(argv[2], where)
        print(json.dumps({"plans": plans, "pages": pages}))
        return 0 if plans else 2
    if len(argv) == 4 and argv[1] == "--matrix":
        where = Path(argv[3])
        where.mkdir(parents=True, exist_ok=True)
        plans, writes, counts = matrix_plans(argv[2], where)
        print(json.dumps({"plans": plans, "writes": writes, **({"left_out": counts} if counts else {})}))
        return 0 if plans else 2
    if len(argv) == 4 and argv[1] == "--forms":
        where = Path(argv[3])
        where.mkdir(parents=True, exist_ok=True)
        plans, pages, made = form_plans(argv[2], where)
        print(json.dumps({"plans": plans, "pages": pages, "forms": made}))
        return 0 if plans else 2
    global SINCE
    if "--newer-than" in argv[3:]:
        at = argv.index("--newer-than")
        SINCE = Path(argv[at + 1]).stat().st_mtime
        argv = argv[:at] + argv[at + 2:]
    if len(argv) not in (3, 5) or (len(argv) == 5 and argv[3] != "--max"):
        print(__doc__, file=sys.stderr)
        return 2
    most = int(argv[4]) if len(argv) == 5 else 900
    where = Path(argv[2])
    where.mkdir(parents=True, exist_ok=True)
    plans, made, asked, left = [], 0, 0, 0
    groups = {}  # the variants of the cases of one plan share its sign-ins and its pages, so they are packed into as few plans as fit
    found, seen = harvest(argv[1])
    # the pages a visitor got (a sign-in page, a public view), under which a refused page is asked again
    public = list(dict.fromkeys(case["path"].split("?")[0] for plan, case, status, _ in worked(argv[1])
                                if 200 <= status < 300 and case.get("method", "GET") == "GET" and identity(plan, case) == "anonymous" and "{" not in case["path"]))[:200]
    values, number = sent_values(argv[1]), 0
    for number, (plan, case, status, place, key, value) in enumerate(refused_statements(argv[1]), start=500000 if SINCE else 200000):
        groups.setdefault(id(plan), (plan, [], []))[2].append((case, list(composed(plan, case, status, place, key, value, number))))
    for number, (plan, case, names) in enumerate(refused_for(argv[1]), start=400000 if SINCE else 100000):
        groups.setdefault(id(plan), (plan, [], []))[2].append((case, list(mends(plan, case, names, number, values, found))))
    # a second pass numbers its variants apart from the first's, so the triage never takes one for the other
    for number, (plan, case, status, pages) in enumerate(worked(argv[1]), start=300000 if SINCE else 0):
        made_here = list(denials(plan, case, number, public)) if status in (401, 403) else list(variants(plan, case, status, number))
        if 200 <= status < 300:
            made_here += swaps(plan, case, number, found, seen)
        groups.setdefault(id(plan), (plan, pages, []))[2].append((case, made_here))
    # When there are more variants than --max, the bypasses, headers of elsewhere and triggers go first; then every
    # request's first parameter with every kind before any request's second, so a cap cuts parameters, never kinds.
    first = {"quote": 1, "expr": 1, "concat": 1, "sqltrue": 1, "sqlfalse": 1, "loopback": 1, "any": 1, "file": 2, "metadata": 2, "path": 2, "scheme": 2, "markup": 3, "cmd": 3}
    # Within one parameter, a quote, an expression and the addresses inside come before the others, and the kinds of one
    # parameter stay together (a true and a false condition).
    order = []
    for plan, pages, items in groups.values():
        for case, more in items:
            for turn, variant in enumerate(more):
                name = variant["id"]
                number, count = re.match(r"[a-z](\d+)-(\d+)?", name).groups()
                tier = 0 if name[0] in "fxrc" or "-h-" in name else 1
                kind = (1 if re.search(r"-(slash|encoded|sel-.*|public-a|dotsemi-a)\Z", name) else 2 if name[0] == "d"
                        else first.get(name.rsplit("-", 1)[1], 2))
                order.append((tier, int(count or 0), kind, int(number), turn, name))
    # The refusals asked again take at most a quarter: an app that refuses hundreds of pages would fill the rest with them.
    chosen_ids, refusals = set(), 0
    for item in sorted(order):
        if len(chosen_ids) >= most:
            break
        if item[-1][0] == "d":
            if refusals >= most // 4:
                continue
            refusals += 1
        chosen_ids.add(item[-1])
    cut_kinds = Counter(item[-1].rsplit("-", 1)[1] for item in order if item[-1] not in chosen_ids and item[-1][0] == "m")
    # The pages read again after the variants: first those beside the objects the variants changed (the same first two path
    # segments: a report's other tabs, the list it shows in), then the rest, VIEWS at most.
    for key, (plan, pages, items) in list(groups.items()):
        near = {"/".join(case["path"].split("?")[0].split("/")[:3]) for case, _ in items}
        ordered = sorted(pages, key=lambda page: "/".join(page["path"].split("?")[0].split("/")[:3]) not in near)
        groups[key] = (plan, ordered[:VIEWS], items)

    def flush(plan, chosen, extra, pages):
        nonlocal made
        if extra:
            whole = cut(plan, chosen + [page["requires"][-1] for page in pages])
            name = where / f"mutate-{len(plans) + 1:02}.json"
            name.write_text(json.dumps({**whole, "cases": whole["cases"] + extra + (pages if accepted(whole, extra + pages) else [])}, indent=1))
            plans.append(str(name))
            made += len(extra)

    # A sign-in's variants come in the last plans: each failed sign-in counts toward a lockout of the account or the
    # address, and a lockout before the other plans would refuse their sign-ins too.
    last_from = None
    for late in (False, True):
        if late and last_from is None:
            last_from = len(plans) + 1
        for plan, pages, items in groups.values():
            sources = [page["requires"][-1] for page in pages]
            chosen, extra = [], []
            for case, more in items:
                if not late:
                    asked += len({variant["id"].rsplit("-", 1)[0] for variant in more})
                for variant in more:
                    if variant.get("_late", False) != late:
                        continue
                    variant.pop("_late", None)
                    needs = [case["id"], *variant.pop("_needs", [])]  # the cases a trigger needs besides the write
                    if variant["id"] not in chosen_ids:
                        left += 1
                        continue
                    base = cut(plan, chosen + needs + sources)
                    if extra and len(base["cases"]) + len(extra) + 1 + len(pages) > dast.LOCAL_CASES:
                        flush(plan, chosen, extra, pages)
                        chosen, extra = [], []
                        base = cut(plan, needs + sources)
                    chosen += [item for item in needs if item not in chosen]
                    if accepted(base, extra + [variant]):
                        extra.append(variant)
                        extra += [read for read in reads_after(variant, pages) if accepted(base, extra + [read])]
                    else:
                        left += 1
            flush(plan, chosen, extra, pages)
    signs = {"sign_ins_from": plans[last_from - 1]} if last_from and last_from <= len(plans) else {}
    told = {"left_out_kinds": dict(cut_kinds)} if cut_kinds else {}
    print(json.dumps({"plans": plans, "variants": made, "parameters": asked, "left_out": left, **told, **signs}))
    return 0 if plans else 2


if __name__ == "__main__":
    __import__("_python").ensure()
    sys.exit(main(sys.argv))
