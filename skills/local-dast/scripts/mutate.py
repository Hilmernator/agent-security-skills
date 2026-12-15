"""Plans that send every parameter of the requests that worked again with values an interpreter or a file path would act on.

    mutate.py <out folder> <plans folder> [--max N]

Reads every run under the out folder (report.json and private/plan.json), takes each case that passed with a success status,
and writes plans into the plans folder (mutate-01.json, ...) for dast.py. Each plan holds the cases a variant needs (its
sign-in, the cases its values come from) and, for each parameter of a case that worked (a query value, a form field, a JSON
value, an id in the path), one variant per kind below. A variant fails its assertion when the answer is a server error, shows
an interpreter's or a stack trace's words, evaluates the arithmetic it was sent, returns a system file, or writes the markup
back unescaped: each failed variant is a candidate. After the variants, each plan reads the pages of its run that worked again
(`seen-…` cases), and none may hold a trace of them: a value stored and shown later, on another page or to another user, is
caught there, and a markup trace names the variant that left it (`<dast-m4-2-markup>`). A value that is a URL is also sent as an address inside (the instance
itself, `[::]`, a file, cloud metadata), and the answer must refuse it. Sign-ins are varied in a session of their own, so a failed variant does
not sign the run's identities out. Deletes, races, witnesses and env-filled fields are left as they are.

Prints {"plans": [...], "variants": N, "parameters": N, "left_out": N}; exit 2 when the out folder holds no case that worked.
"""

import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dast  # noqa: E402  the runner beside this one: its plan checks and its cut of a plan to what a case needs

PRODUCT = "128323"  # 9871 * 13: a page that shows it was asked to compute it
SIGNS = ["SQL syntax", "SQLSTATE", "syntax error at or near", "unterminated quoted string", "Unclosed quotation mark", "ORA-0",
         "sqlite3.", "psycopg", "Traceback (most recent call last)", "java.lang.", "freemarker", "groovy.lang", "javax.el",
         "<b>Warning</b>:", "<b>Fatal error</b>", ") gid=", "root:x:0:0", "[boot loader]"]
KINDS = {  # name: (value from the original and the variant's id, the words its answer must not hold)
    "quote": (lambda value, tag: f"{value}'\"", lambda tag: SIGNS),
    "expr": (lambda value, tag: "{{9871*13}}${9871*13}#{9871*13}<%=9871*13%>%{9871*13}", lambda tag: [PRODUCT, *SIGNS]),
    "path": (lambda value, tag: "../../../../../../../../../../etc/passwd", lambda tag: SIGNS),
    "cmd": (lambda value, tag: f"{value};id;`id`$(id)|id", lambda tag: SIGNS),
    "markup": (lambda value, tag: f"{value}<dast-{tag}>", lambda tag: [f"<dast-{tag}>", *SIGNS[:-3]]),
}
# What a variant leaves behind where it is shown later (a stored name, a preview, another user's page): the pages that worked
# are read again after the variants, and none may hold the markup unescaped, the computed number, the file or the command's output.
TRACES = ["<dast-m", PRODUCT, "root:x:0:0", ") gid="]
VIEWS = 15
REFUSALS = [400, 401, 403, 404, 405, 409, 413, 415, 422]
URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.I)
# A value that is an address the server will call or open gets one the server must refuse to: itself, every address, a file,
# a cloud's metadata. Accepted with success, the guard that should stand between a user's address and the inside is missing.
INSIDE = {"loopback": "http://127.0.0.1:{port}/", "any": "http://[::]:{port}/", "file": "file:///etc/passwd",
          "metadata": "http://169.254.169.254/latest/meta-data/"}
KEPT = {"id", "path", "method", "headers", "headers_env", "json", "json_env", "form", "form_env", "multipart", "session", "requires", "timeout"}


def views(plan, report):
    """Re-reads of the GETs of a run that answered with success, each page and identity once: after the variants, none may hold
    a trace of them."""
    cases, seen, out = {case["id"]: case for case in plan["cases"]}, set(), []
    for row in report["cases"]:
        case = cases.get(row["id"])
        if (case and case.get("method", "GET") == "GET" and row.get("state") == "pass" and 200 <= row.get("status", 0) < 300
                and not {"witness", "parallel", "session_token"} & case.keys() and (case["path"], case.get("session")) not in seen):
            seen.add((case["path"], case.get("session")))
            again = {key: item for key, item in case.items() if key in KEPT}
            again.update({"id": f"seen-{len(out)}-{case['id']}"[:64].rstrip("-"), "expect_status": [row["status"]], "forbid_text": TRACES,
                          "requires": case.get("requires", []) + [case["id"]]})
            out.append(again)
    return out[:VIEWS]


def worked(out):
    """(plan, case, status, views) for each case that passed with a success status, newest run first, each request shape once."""
    seen = set()
    for report in sorted(Path(out).glob("*/report.json"), key=lambda path: path.stat().st_mtime, reverse=True):
        source = report.parent / "private" / "plan.json"
        if not source.is_file():
            continue
        plan, answers = json.loads(source.read_text()), json.loads(report.read_text())
        cases, pages = {case["id"]: case for case in plan["cases"]}, views(json.loads(source.read_text()), answers)
        for row in answers["cases"]:
            case = cases.get(row["id"])
            if not case or row.get("state") != "pass" or not 200 <= row.get("status", 0) < 400:
                continue
            if {"witness", "parallel"} & case.keys() or case.get("method", "GET") == "DELETE":
                continue
            shape = (case.get("method", "GET"), re.sub(r"/[0-9]+(?=/|$)|\{[a-z][a-z0-9_]*\}", "/x", case["path"].split("?")[0]),
                     tuple(sorted(dict(parse_qsl(urlsplit(case["path"]).query)))), tuple(sorted(case.get("form", {}))), tuple(sorted(case.get("json", {}) if isinstance(case.get("json"), dict) else [])))
            if shape not in seen:
                seen.add(shape)
                yield plan, case, row["status"], pages


def parameters(case):
    """(place, key, value) for each value a variant may change: a query value, the last numeric or {name} segment of the path, a form
    field, a JSON value at any depth (its key is the path of keys and indexes)."""
    path, _, query = case["path"].partition("?")
    for key, value in parse_qsl(query, keep_blank_values=True):
        yield "query", key, value
    segments = path.split("/")
    for index in range(len(segments) - 1, 0, -1):
        if re.fullmatch(r"[0-9]+|\{[a-z][a-z0-9_]*\}", segments[index]):
            yield "segment", index, segments[index]
            break
    for key, value in case.get("form", {}).items():
        yield "form", key, value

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
    else:
        holder = case["json"]
        for step in key[:-1]:
            holder = holder[step]
        holder[key[-1]] = value
    return case


def variants(plan, case, status, number):
    """The variant cases of one case that worked, each after the case itself."""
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
    for count, (place, key, value) in enumerate(parameters(case)):
        if place == "segment" and not str(value).isdigit() and not str(value).startswith("{"):
            continue
        for kind, (make, words) in KINDS.items():
            if place == "segment" and kind == "markup":
                continue
            tag = f"m{number}-{count}-{kind}"
            varied = changed(base, place, key, make(value, tag))
            varied.update({"id": tag, "expect_status": statuses, "forbid_text": words(tag), "after": [case["id"]]})
            yield varied
        if isinstance(value, str) and URL.match(value):
            port = str(urlsplit(plan["target"]).port)
            for kind, address in INSIDE.items():
                varied = changed(base, place, key, address.replace("{port}", port))
                varied.update({"id": f"m{number}-{count}-{kind}", "expect_status": REFUSALS, "forbid_text": SIGNS, "after": [case["id"]]})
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


def main(argv):
    if len(argv) not in (3, 5) or (len(argv) == 5 and argv[3] != "--max"):
        print(__doc__, file=sys.stderr)
        return 2
    most = int(argv[4]) if len(argv) == 5 else 600
    where = Path(argv[2])
    where.mkdir(parents=True, exist_ok=True)
    plans, made, asked, left = [], 0, 0, 0
    groups = {}  # the variants of the cases of one plan share its sign-ins and its pages, so they are packed into as few plans as fit
    for number, (plan, case, status, pages) in enumerate(worked(argv[1])):
        groups.setdefault(id(plan), (plan, pages, []))[2].append((case, list(variants(plan, case, status, number))))

    def flush(plan, chosen, extra, pages):
        nonlocal made
        if extra:
            whole = cut(plan, chosen + [page["requires"][-1] for page in pages])
            name = where / f"mutate-{len(plans) + 1:02}.json"
            name.write_text(json.dumps({**whole, "cases": whole["cases"] + extra + (pages if accepted(whole, extra + pages) else [])}, indent=1))
            plans.append(str(name))
            made += len(extra)

    for plan, pages, items in groups.values():
        sources = [page["requires"][-1] for page in pages]
        chosen, extra = [], []
        for case, more in items:
            asked += len({variant["id"].rsplit("-", 1)[0] for variant in more})
            for variant in more:
                if made + len(extra) >= most:
                    left += 1
                    continue
                base = cut(plan, chosen + [case["id"]] + sources)
                if extra and len(base["cases"]) + len(extra) + 1 + len(pages) > dast.LOCAL_CASES:
                    flush(plan, chosen, extra, pages)
                    chosen, extra = [], []
                    base = cut(plan, [case["id"]] + sources)
                if case["id"] not in chosen:
                    chosen.append(case["id"])
                if accepted(base, extra + [variant]):
                    extra.append(variant)
                else:
                    left += 1
        flush(plan, chosen, extra, pages)
    print(json.dumps({"plans": plans, "variants": made, "parameters": asked, "left_out": left}))
    return 0 if plans else 2


if __name__ == "__main__":
    __import__("_python").ensure()
    sys.exit(main(sys.argv))
