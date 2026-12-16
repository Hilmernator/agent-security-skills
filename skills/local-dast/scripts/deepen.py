#!/usr/bin/env python3
"""After the access plans: send the forms the pages showed, vary every request that worked, twice, and triage. Python 3.10+.

    deepen.py <out folder> [--max N] [--minutes M] <dast.py options: --http-only, or --zap-archive Z --java J>

One command for what mutate.py does in steps, so that none of them is left out:
  0. `mutate.py --crawl`, three times: as each identity, the links its pages showed that it had not asked;
  1. `mutate.py --forms`: each form the runs' pages showed, sent by the identity that saw it;
  2. `mutate.py --matrix`: each write that worked, sent again as every other identity, judged by what the owner reads back;
  2b. `mutate.py --sweep`, `--sweep-read`, `--stored`: each write again with a token in each text field, every page read as
      each identity, and where a token showed, the field sent with each kind of value and that page read as that identity;
  3. `mutate.py`: each parameter of every request that worked, with every kind of value, and the refusals asked again;
  4. `mutate.py --newer-than`: what the first pass mended or opened, varied in turn;
  5. `mutate.py --triage`: the failed variants, strongest first.
Each plan runs with `dast.py --allow-writes --out <out folder>` and the options given. The plans are written into
<out folder>/deepen/, and deepen.json there lists the plans that ran, so a stopped command goes on where it stopped: it
stops by itself after --minutes (8), below a shell's usual time limit. Prints {"done": true|false, "steps": {...},
"triage": {counts}, "first": [...]}; with "done": false, run the same command again. It writes into the instance as the
active scan does: run it after the access plans, and reset before anything else.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def mutate(*args):
    """mutate.py's own output; {} when it wrote nothing."""
    done = subprocess.run([sys.executable, str(HERE / "mutate.py"), *map(str, args)], capture_output=True, text=True)
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {}


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    out, rest = Path(argv[1]), argv[2:]
    most, minutes, options = "900", 8.0, []
    while rest:
        item = rest.pop(0)
        if item == "--max" and rest:
            most = rest.pop(0)
        elif item == "--minutes" and rest:
            minutes = float(rest.pop(0))
        else:
            options.append(item)
    if not ("--http-only" in options or "--zap-archive" in options):
        print("give dast.py's --http-only, or --zap-archive and --java, as for the other plans", file=sys.stderr)
        return 2
    where = out / "deepen"
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_file = where / "deepen.json"
    state = json.loads(state_file.read_text()) if state_file.is_file() else {"steps": {}, "ran": []}
    stop = time.monotonic() + minutes * 60

    def save():
        state_file.write_text(json.dumps(state, indent=1))

    def run_all(plans):
        """Run the plans not run yet; False when the time ran out first."""
        for plan in plans:
            if plan in state["ran"]:
                continue
            if time.monotonic() > stop:
                return False
            subprocess.run([sys.executable, str(HERE / "dast.py"), plan, "--allow-writes", "--out", str(out), *options],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=os.environ)
            state["ran"].append(plan)
            save()
        return True

    steps = [*((f"crawl{depth}", lambda depth=depth: mutate("--crawl", out, where / f"crawl{depth}")) for depth in (1, 2, 3)),
             ("forms", lambda: mutate("--forms", out, where / "forms")),
             ("matrix", lambda: mutate("--matrix", out, where / "matrix")),
             ("sweep", lambda: mutate("--sweep", out, where / "sweep")),
             ("sweepread", lambda: mutate("--sweep-read", out, where / "sweepread")),
             ("stored", lambda: mutate("--stored", out, where / "stored")),
             ("vary", lambda: mutate(out, where / "vary", "--max", most)),
             ("again", lambda: mutate(out, where / "again", "--max", most, "--newer-than", state_file))]
    for name, make in steps:
        step = state["steps"].get(name)
        if step is None:
            if name == "again":
                save()  # its mtime marks the runs the second pass varies: those made after it, by the first pass
                os.utime(state_file, (state["vary_started"], state["vary_started"]))
            if name == "vary":
                state["vary_started"] = time.time()
            told = make()
            step = state["steps"][name] = {"plans": told.get("plans", []), **{key: value for key, value in told.items() if key != "plans"}}
            save()
        if not run_all(step["plans"]):
            print(json.dumps({"done": False, "stopped_in": name, "ran": len(state["ran"]),
                              "next": "run the same command again: it goes on where it stopped"}))
            return 3
    found = subprocess.run([sys.executable, str(HERE / "mutate.py"), "--triage", str(out)], capture_output=True, text=True)
    try:
        triage = json.loads(found.stdout)
    except ValueError:
        triage = {}
    state["done"] = True
    save()
    steps_told = {name: {key: value for key, value in step.items() if key != "plans"} | {"plans": len(step["plans"])}
                  for name, step in state["steps"].items()}
    print(json.dumps({"done": True, "steps": steps_told, "triage": triage.get("counts", {}), "first": triage.get("first", []),
                      **({"took_effect": triage["took_effect"]} if triage.get("took_effect") else {})}, indent=1))
    return 0


if __name__ == "__main__":
    __import__("_python").ensure()
    sys.exit(main(sys.argv))
