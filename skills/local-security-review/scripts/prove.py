#!/usr/bin/env python3
"""Run a finding's proof test twice, each time in a fresh copy of the prepared copy, and record the outcome in proofs.json.

The agent writes the test; this script decides whether it proves anything. A proof counts only when both
runs fail and both outputs contain the marker, a text that appears in the test's assertion message and
nowhere in the command, so a crash or a missing file does not pass for a crossed boundary.
render_review.py reads proofs.json beside the report and gives `confirmed` only to IDs proven here.

  prove.py <report.json> <ID> --copy <dir> --test <path in copy> --expect <marker> -- <command ...>
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `python3 -I` leaves the script's folder off the import path
import argparse
import datetime
import fcntl
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from render_review import proven, write_private


def overlaps(a, b):
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report", type=Path)
    parser.add_argument("id", help="the finding the test proves; several IDs of one group as ID,ID,...")
    parser.add_argument("--copy", type=Path, required=True, help="temporary copy of the repository; the command runs here")
    parser.add_argument("--test", required=True, help="the proof test, relative to the copy")
    parser.add_argument("--expect", required=True, help="marker from the test's assertion message")
    parser.add_argument("--cwd", default=".", help="folder inside the copy to run the command from (a project whose tests start in a subfolder)")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--same-copy", action="store_true",
                        help="run both attempts in the copy itself instead of a fresh copy each (for a copy too large to duplicate)")
    parser.add_argument("--reset", help="with --same-copy: how the state of the first attempt is undone before the second")
    argv = sys.argv[1:] if argv is None else list(argv)
    split = argv.index("--") if "--" in argv else len(argv)
    args, command = parser.parse_args(argv[:split]), argv[split + 1:]
    copy = args.copy.resolve()
    report = json.loads(args.report.read_text())
    target = Path(report["target"]).resolve()
    ids = [part.strip() for part in args.id.split(",") if part.strip()]
    # An AGENT- finding may be proven before agent_findings.json holds it; render_review.py checks those.
    unknown = sorted({i for i in ids if not i.startswith("AGENT-")} - {f["id"] for f in report.get("findings", [])})
    if not ids or unknown:
        parser.error("no such finding in report.json: " + (", ".join(unknown) or "(no ID given)"))
    test = (copy / args.test).resolve()
    if not command:
        parser.error("give the test command after --")
    if overlaps(copy, target):
        parser.error("--copy overlaps the reviewed repository; prove only in a temporary copy")
    if not test.is_relative_to(copy) or not test.is_file():
        parser.error("--test must name a file inside the copy")
    if not args.expect.strip() or args.expect not in test.read_text(errors="replace") or any(args.expect in part for part in command):
        parser.error("--expect must appear literally in the test file and not in the command; for a message built with an "
                     "f-string, give its fixed text before the first {...}")
    if not (copy / args.cwd).resolve().is_relative_to(copy) or not (copy / args.cwd).is_dir():
        parser.error("--cwd must name a folder inside the copy")
    if len(command) == 1 and " " in command[0]:
        parser.error("give the command as separate words after --, not one quoted string (a shell variable holding the "
                     "command is not split in zsh)")
    if args.same_copy and not (args.reset or "").strip():
        parser.error("--same-copy needs --reset saying how the first attempt's state is undone")

    runs = []
    for _ in range(2):
        # Each attempt starts from the prepared copy, so nothing the first attempt left (files, a database) decides the second.
        # Beside the prepared copy, not in the system temp folder: a sandbox that may read the copy may read there too.
        with tempfile.TemporaryDirectory(dir=copy.parent, prefix=f".{copy.name}-attempt-") as scratch:
            where = copy if args.same_copy else Path(scratch) / copy.name  # same name: settings often import the folder by it
            if not args.same_copy:
                shutil.copytree(copy, where, symlinks=True)
            argv = [part.replace(str(copy), str(where)) for part in command]
            try:
                done = subprocess.run(argv, cwd=where / args.cwd, capture_output=True, text=True, errors="replace",
                                      stdin=subprocess.DEVNULL, timeout=args.timeout)
                runs.append({"exit": done.returncode, "marker": args.expect in done.stdout + done.stderr})
                if not (done.returncode and runs[-1]["marker"]):
                    # Say why this attempt proves nothing: the end of the test's own output (to stderr, not into proofs.json).
                    tail = (done.stdout + done.stderr).strip().splitlines()[-30:]
                    print(f"attempt {len(runs)}: exit {done.returncode}, marker {'found' if runs[-1]['marker'] else 'absent'}; "
                          "end of output:\n" + "\n".join(tail), file=sys.stderr)
            except subprocess.TimeoutExpired:
                runs.append({"exit": None, "marker": False})
                print(f"attempt {len(runs)}: no result within {args.timeout} s", file=sys.stderr)
    isolation = f"same copy; reset: {args.reset.strip()}" if args.same_copy else "fresh copy of the prepared copy for each attempt"
    record = {"test": args.test, "command": command, "expect": args.expect, "runs": runs, "isolation": isolation,
              "date": datetime.date.today().isoformat(), "source": test.read_text(errors="replace")}
    record["proven"] = proven(record)  # for a reader; render_review recomputes it from the runs
    path = args.report.parent / "proofs.json"
    # Proofs run in parallel (one per finding); a lock makes each read-modify-write whole, so none is lost.
    with open(args.report.parent / ".proofs.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        proofs = json.loads(path.read_text()) if path.is_file() else {}
        for finding_id in ids:
            proofs[finding_id] = record  # the latest attempt counts, so a stale success never outlives a failed rerun
        write_private(path, json.dumps(proofs, indent=2) + "\n")
    print(json.dumps({"id": ",".join(ids), "proven": proven(record), "runs": runs}))
    return 0 if proven(record) else 1


if __name__ == "__main__":
    __import__("_python").ensure()  # Python 3.10+ even when python3 is 3.9
    sys.exit(main())
