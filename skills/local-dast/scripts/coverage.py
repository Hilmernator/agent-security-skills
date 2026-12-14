#!/usr/bin/env python3
"""Which of the app's routes the runs so far have exercised, and which they have not. Python 3.10+.

  coverage.py <routes.json> <out folder>

routes.json is the Routes list of step 3, one object per route the instance serves:

  [{"method": "GET", "path": "/api/docs/{id}"},
   {"method": "POST", "path": "/api/import", "why_not": "needs the billing service, which the disposable copy does not run"},
   {"method": "GET", "path": "/api/me/{section}", "one_identity": "always the caller's own record; the segment is a tab name"}]

The out folder is the one given to `dast.py --out`; every run directory in it counts. A case counts for a route when it
ran (it got an answer) and its method and path fit the route. Prints one JSON object:

  missing         routes with no case that ran and no `why_not`
  one_identity    routes that name an object ({...}, :name or <name> in the path) and were sent by one identity only, with
                  no `one_identity` saying why that is enough: nobody asked whether a second user gets the same object
  not_a_route     cases that ran against a path no route fits: the list is short of a route
  covered, excused, routes: counts

Exit 0 when `missing`, `one_identity` and `not_a_route` are empty, 1 otherwise, 2 when the input cannot be read.
It reads the private plans for methods, paths and identity labels only, and prints none of their values.
"""
import json
from pathlib import Path
import re
import sys

PARAMETER = re.compile(r"\{[^/]*\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/]*>")


def pattern(path):
    """A route's path as a pattern, and how many of its segments are literal (the better fit when two routes match)."""
    parts = [part for part in path.split("?")[0].strip("/").split("/")]
    regex = "/".join((".+" if ":path" in part or part in ("*", "**") else "[^/]+") if PARAMETER.search(part) or "*" in part else re.escape(part) for part in parts)
    return re.compile("/" + regex + "/?"), sum(not PARAMETER.search(part) and "*" not in part for part in parts)


def identity(case):
    return case.get("session") or "+".join(sorted(case.get("headers_env", {}).values())) or "anonymous"


def ran_cases(out):
    """(method, path with every {name} as one segment, identity, case id) for each case that got an answer in any run under out."""
    for report in sorted(Path(out).glob("*/report.json")):
        plan = report.parent / "private" / "plan.json"
        if not plan.is_file():
            continue
        cases = {case["id"]: case for case in json.loads(plan.read_text())["cases"]}
        for row in json.loads(report.read_text())["cases"]:
            case = cases.get(row["id"])
            if case and "status" in row | ({"status": 0} if "answers" in row else {}) and "witness" not in case:
                yield case.get("method", "GET"), re.sub(r"\{[a-z][a-z0-9_]*\}", "x", case["path"].split("?")[0]), identity(case), case["id"]


def coverage(routes, cases):
    shaped = [(route, *pattern(route["path"])) for route in routes]
    seen, stray = {index: set() for index in range(len(routes))}, set()
    for method, path, who, label in cases:
        fits = [(literal, index) for index, (route, regex, literal) in enumerate(shaped) if route["method"].upper() == method and regex.fullmatch(path)]
        if fits:
            seen[max(fits)[1]].add(who)
        else:
            stray.add(label)
    name = lambda route: f"{route['method'].upper()} {route['path']}"
    missing = [name(route) for index, route in enumerate(routes) if not seen[index] and not route.get("why_not")]
    alone = [name(route) for index, route in enumerate(routes)
             if len(seen[index]) == 1 and PARAMETER.search(route["path"]) and not route.get("one_identity")]
    return {"routes": len(routes), "covered": sum(bool(who) for who in seen.values()),
            "excused": sum(not seen[index] and bool(route.get("why_not")) for index, route in enumerate(routes)),
            "missing": missing, "one_identity": alone, "not_a_route": sorted(stray)}


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    try:
        routes = json.loads(Path(argv[1]).read_text())
        if not isinstance(routes, list) or not routes or any(
                not isinstance(route, dict) or not isinstance(route.get("method"), str) or not isinstance(route.get("path"), str)
                or not route["path"].startswith("/") or set(route) - {"method", "path", "why_not", "one_identity", "who"} for route in routes):
            raise ValueError
        result = coverage(routes, list(ran_cases(argv[2])))
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({"status": "unreadable", "error": "routes.json is a nonempty list of {method, path} with optional who, why_not and one_identity; the folder holds dast.py runs"}))
        return 2
    print(json.dumps(result, indent=1))
    return 1 if result["missing"] or result["one_identity"] or result["not_a_route"] else 0


if __name__ == "__main__":
    __import__("_python").ensure()
    sys.exit(main(sys.argv))
