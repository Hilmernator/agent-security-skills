#!/usr/bin/env python3
"""List every function and route registration with the access checks it calls, so the one without is seen.

  checks.py <repository-root> [path ...] [--check REGEX ...]

Reviews missed the handler that lacks the check its siblings call (the page loader without the administrator check its
save action has, the one route registered without the permission middleware): nothing is wrong in that handler until
it is read beside the others. Give the folders that hold the entrypoints. Without --check the script finds the names
the code uses for access checks by itself (names built on admin, owner, permission, role, authorize and the like that
occur in three functions or more) and prints them first; name the project's own with --check when it misses them
(the functions, decorators and middleware that decide who may call). Each line of the table is

  <path>:<line>  <function or route>  <the checks named in it, or ->

A check counts when its name occurs between the start of the unit and the start of the next one (a decorator or
attribute counts for the function below it; a class is a line of its own, with the checks declared on the class). It says nothing about a check made by a caller, a wrapper or a router
group: that is for the reader to name. Functions are recognised in Python, JavaScript/TypeScript, Rust, Go, Ruby and
PHP; test code and vendored code are left out, as in sinks.py.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `python3 -I` leaves the script's folder off the import path
import argparse
import collections
import re
from pathlib import Path

from sinks import SKIP_DIRS, SOURCE, TEST

UNIT = re.compile(
    r"^\s*(?:(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)"            # Rust
    r"|(?:async\s+)?def\s+(\w+)"                                                      # Python, Ruby
    r"|(?:export\s+)?(?:abstract\s+)?class\s+(\w+)"                                   # a class holds its own declared checks
    r"|func\s+(?:\([^)]*\)\s*)?(\w+)"                                                 # Go
    r"|(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?function\s*\*?\s*(\w+)"  # JS, PHP
    r"|(?:export\s+)?const\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=]+)?=>"  # arrow function
    r"|((?:\w+\.)*(?:router|app|route|routes|api|server|r|g|e)\.(?:get|post|put|patch|delete|all|head|options|any)\s*\(.{0,60}))",  # route
    re.I)
ATTRIBUTE = re.compile(r"^\s*(@\w|#\[)")
# Names code gives its access checks. Wide on purpose: a wrong name costs a word on some lines, a missed one hides a check.
ACCESS = re.compile(
    r"\b(?:(?:is|has|can|require|requires|ensure|check|verify|authorize|authenticate|validate)_?[A-Za-z_]*?"
    r"(?:admin|owner|permission|role|access|auth|member|login|logged|scope|tenant|team|org|user|token|key|session)\w*"
    r"|\w*(?:[Pp]ermission|[Rr]bac|[Aa]uthoriz|login_required|is_superuser|is_staff)\w*)\b")


def units(text):
    """(line, name, text) of each function or route registration; the text runs to the start of the next one."""
    found, pending = [], ""
    for number, line in enumerate(text.splitlines(), 1):
        match = UNIT.match(line)
        if match:
            found.append([number, next(g for g in match.groups() if g).strip(), pending + line])
            pending = ""
        elif ATTRIBUTE.match(line):
            pending += line + "\n"  # belongs to the function below
        elif found:
            found[-1][2] += "\n" + line
    return found


def table(root, paths, checks):
    rows = []
    for start in paths or ["."]:
        for folder, dirs, files in os.walk((root / start).resolve()):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for name in sorted(files):
                path = Path(folder, name)
                rel = path.relative_to(root).as_posix()
                if path.suffix not in SOURCE or TEST.search(rel) or name.endswith((".min.js", ".bundle.js")):
                    continue
                try:
                    text = path.read_text(errors="replace")
                except OSError:
                    continue
                for number, unit, body in units(text):
                    rows.append((rel, number, unit, body))
    if not checks:  # the names the code itself uses, in three units or more; a unit's own name does not count
        seen = collections.Counter(name for _, _, unit, body in rows for name in set(ACCESS.findall(body)) if name != unit)
        checks = [re.compile(rf"\b{re.escape(name)}\b") for name, count in seen.most_common(12) if count >= 3]
    return [(rel, number, unit, [c.pattern for c in checks if c.search(body)]) for rel, number, unit, body in rows], checks


def name(pattern):
    """A found check is printed as the name it is, a given one as it was given."""
    plain = re.fullmatch(r"\\b([\w\\]+)\\b", pattern)
    return plain.group(1).replace("\\", "") if plain else pattern


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", type=Path)
    parser.add_argument("paths", nargs="*", help="folders or files under the root that hold the entrypoints (default: all)")
    parser.add_argument("--check", action="append", default=[], metavar="REGEX",
                        help="a check's name as the code writes it, one --check per kind of check (default: found by name)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    rows, checks = table(root, args.paths, [re.compile(c) for c in args.check])
    if not args.check:
        print("checks found: " + (" ".join(c.pattern.replace("\\b", "").replace("\\", "") for c in checks) or "none; name them with --check"))
    width = max((len(unit) for _, _, unit, _ in rows), default=0)
    for rel, number, unit, called in rows:
        print(f"{rel}:{number}  {unit:<{min(width, 60)}}  {' '.join(name(c) for c in called) or '-'}")
    for check in checks:
        print(f"{name(check.pattern)}: {sum(check.pattern in called for _, _, _, called in rows)} of {len(rows)} functions and routes")
    return 0


if __name__ == "__main__":
    __import__("_python").ensure()  # Python 3.10+ even when python3 is 3.9
    import signal
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())
