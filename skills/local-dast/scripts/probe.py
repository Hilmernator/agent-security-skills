#!/usr/bin/env python3
"""Run a standard DAST tool against the disposable instance, inside the runner's limits.

  probe.py discover <origin> --out DIR            ffuf: paths the instance answers that no route declares
  probe.py nuclei <origin> --out DIR              nuclei: known exposures, misconfigurations, default logins
  probe.py schema <origin> <openapi> --out DIR    Schemathesis: generated and stateful requests from the API description

The origin is http://127.0.0.1:PORT. `--as NAME HEADER DAST_VARIABLE` sends a header as an identity (repeatable;
for `schema`, two or more identities make Schemathesis replay each one's reads as the others). Each command prints a
summary without bodies; raw output stays in <run>/private/.
"""
import _python

_python.ensure()

import argparse  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}\Z")
NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
TAGS = re.compile(r"[a-z0-9-]{1,32}(,[a-z0-9-]{1,32}){0,19}\Z")
PATHS = Path(__file__).with_name("paths.txt")
INSTALL = {"ffuf": "brew install ffuf", "nuclei": "brew install nuclei, then nuclei -update-templates",
           "schemathesis": "brew install schemathesis"}
# Conformance to the description is not a security question; what is left asks about errors, auth and objects.
NOT_SECURITY = "status_code_conformance,content_type_conformance,response_headers_conformance,allow_header_conformance,positive_data_acceptance"
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def origin_of(text):
    """The loopback origin a probe may send to, or ValueError."""
    # ponytail: loopback only; a deployed target needs remote mode's checks and a rate its provider allows.
    parts = urlsplit(text)
    if parts.scheme != "http" or parts.hostname not in LOOPBACK or not parts.port or parts.username or parts.query or parts.fragment \
            or parts.path not in ("", "/"):
        raise ValueError("a probe sends only to http://127.0.0.1:PORT, the disposable instance")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"http://{host}:{parts.port}"


def identities(given):
    """[(name, header, value)] from --as, values read from DAST_ variables and never printed."""
    out = []
    for name, header, variable in given or ():
        if not NAME.match(name) or not HEADER_NAME.match(header) or not variable.startswith("DAST_"):
            raise ValueError("--as takes a short lowercase name, a header name and a DAST_ variable")
        value = os.environ.get(variable)
        if not value or "\n" in value or "\r" in value:
            raise ValueError(f"{variable} is not set to a one-line value")
        out.append((name, header, value))
    if len({name for name, _, _ in out}) != len(out):
        raise ValueError("each --as needs a name of its own")
    return out


def tool(name):
    path = shutil.which(name)
    if not path:
        raise ValueError(f"{name} is not installed: {INSTALL[name]}")
    return path


def call(argv, private, seconds):
    """Run a tool with a clean environment and a hard stop; 'complete' or why not."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("DAST_")}
    with open(private / "log.txt", "w") as log:
        try:
            code = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, cwd=private, timeout=seconds + 60).returncode
        except subprocess.TimeoutExpired:
            return "cut-short"
    return "complete" if code in (0, 1) else f"exit-{code}"


def discover(origin, private, who, seconds, writes):
    raw = private / "ffuf.json"
    argv = [tool("ffuf"), "-u", origin + "/FUZZ", "-w", str(PATHS), "-ac", "-mc", "all", "-fc", "404", "-rate", "50", "-t", "5",
            "-timeout", "5", "-maxtime", str(seconds), "-of", "json", "-o", str(raw), "-s", "-noninteractive"]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    status = call(argv, private, seconds)
    results = json.loads(raw.read_text()).get("results", []) if raw.exists() else []
    found = sorted({("/" + row["input"]["FUZZ"], row["status"], row["length"]) for row in results})
    return status, [{"path": path, "status": code, "length": length} for path, code, length in found]


def nuclei(origin, private, who, seconds, writes, tags=None):
    raw = private / "nuclei.jsonl"
    # No out-of-band service, no update check, http templates only; a template that floods is left out.
    argv = [tool("nuclei"), "-u", origin, "-pt", "http", "-ni", "-duc", "-etags", "dos", "-rl", "50", "-c", "10", "-timeout", "5",
            "-retries", "0", "-jsonl", "-o", str(raw), "-silent", "-nc", "-omit-raw"]
    if tags:
        argv += ["-tags", tags]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    status = call(argv, private, seconds)
    seen = {}
    for line in raw.read_text().splitlines() if raw.exists() else ():
        row = json.loads(line)
        info = row.get("info", {})
        key = (row.get("template-id"), urlsplit(row.get("matched-at", "")).path or "/")
        seen[key] = {"template": key[0], "name": info.get("name"), "severity": info.get("severity", "unknown"), "path": key[1],
                     "tags": info.get("tags", [])}
    return status, sorted(seen.values(), key=lambda f: (RANK.get(f["severity"], 5), f["template"], f["path"]))


def schema(origin, private, who, seconds, writes, location):
    if location.startswith(("http://", "https://")):
        parts = urlsplit(location)
        if origin_of(f"{parts.scheme}://{parts.netloc}") != origin:
            raise ValueError("the API description must come from the same origin as the target, or from a file")
    elif not Path(location).is_file():
        raise ValueError(f"no such API description: {location}")
    raw = private / "schemathesis.json"
    argv = [tool("schemathesis")]
    if who:
        auth = private / "auth.json"
        auth.write_text(json.dumps({"auth": [{"name": name, "fixedHeaders": [{"name": header, "value": value}]} for name, header, value in who]}))
        config = private / "schemathesis.toml"
        peers = ", ".join(json.dumps(name) for name, _, _ in who)
        config.write_text(f"[auth.wfc]\npath = {json.dumps(str(auth))}\nuser = {json.dumps(who[0][0])}\n" + (f"peers = [{peers}]\n" if len(who) > 1 else ""))
        argv += ["--config-file", str(config)]
    argv += ["run", location, "--origin", origin, "--checks", "all", "--exclude-checks", NOT_SECURITY, "--max-time", str(seconds),
             "--rate-limit", "1200/m", "--request-timeout", "10", "--max-redirects", "0", "--workers", "2", "--no-color",
             "--report", "json", "--report-json-path", str(raw), "--report-dir", str(private), "--output-sanitize", "true"]
    if not writes:
        argv += ["--include-method", "GET"]
    status = call(argv, private, seconds)
    if not raw.exists():
        return status, [], {}
    report = json.loads(raw.read_text())
    if report.get("stop_reason") == "max_time":
        status = "time-spent"  # Schemathesis repeats until its time is spent: the end of the budget, not a cut.
    found = [{key: failure.get(key) for key in ("code", "title", "severity", "count", "operations")} for failure in report.get("failures", [])]
    extra = {"tested": report.get("operations", {}).get("tested"), "selected": report.get("operations", {}).get("selected"),
             "phases": {name: phase.get("status") for name, phase in report.get("phases", {}).items()},
             "warnings": sorted(name for name, items in report.get("warnings", {}).items() if items), "errors": len(report.get("errors", []))}
    return status, found, extra


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("discover", "nuclei", "schema"))
    parser.add_argument("origin")
    parser.add_argument("location", nargs="?", help="schema: the OpenAPI document, a file or a URL on the same origin")
    parser.add_argument("--out", required=True, help="the private folder the runs of dast.py use")
    parser.add_argument("--as", dest="who", nargs=3, action="append", metavar=("NAME", "HEADER", "DAST_VARIABLE"))
    parser.add_argument("--allow-writes", action="store_true", help="schema: send every method, not only GET")
    parser.add_argument("--seconds", type=int, default=300, help="time budget, 30 to 900 (default 300)")
    parser.add_argument("--tags", help="nuclei: only templates with these tags")
    args = parser.parse_args()
    try:
        origin = origin_of(args.origin)
        who = identities(args.who)
        if not 30 <= args.seconds <= 900:
            raise ValueError("--seconds is 30 to 900")
        if args.tags and (args.command != "nuclei" or not TAGS.match(args.tags)):
            raise ValueError("--tags is for nuclei: lowercase tags, comma-separated")
        if (args.location is None) != (args.command != "schema"):
            raise ValueError("schema takes the API description; the others take none")
        out = Path(args.out)
        if not out.is_dir():
            raise ValueError("--out must be an existing private folder")
        directory = Path(tempfile.mkdtemp(prefix=f"local-dast-{args.command}-", dir=out))
        private = directory / "private"
        private.mkdir(mode=0o700)
        if args.command == "schema":
            status, found, extra = schema(origin, private, who, args.seconds, args.allow_writes, args.location)
        elif args.command == "nuclei":
            (status, found), extra = nuclei(origin, private, who, args.seconds, args.allow_writes, args.tags), {}
        else:
            (status, found), extra = discover(origin, private, who, args.seconds, args.allow_writes), {}
    except ValueError as error:
        print(f"probe: {error}", file=sys.stderr)
        return 2
    summary = {"tool": args.command, "run": str(directory), "status": status, "as": [name for name, _, _ in who], "found": found, **extra}
    (directory / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0 if status in ("complete", "time-spent") else 2


if __name__ == "__main__":
    sys.exit(main())
