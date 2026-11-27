#!/usr/bin/env python3
"""Inventory of tool names outside the parser's lists (methods review B1, path 3).

Usage: tool_inventory.py data/<env>.jsonl [...]   (all ten shards for the full table)
Same de-dup as build_cache.py. For every tool function that is not in BASH_FUNCS, EDIT_FUNCS or
TEST_FUNCS: calls, trajectories by kind, the runs that call it, the argument keys, and how many
calls errored with "Tool <name> not found" or unparseable arguments (the tool did not exist in
that run). Names and keys only: no argument value or output text is printed (a key that is not
an identifier is masked). Stdlib only.
"""

import json
import re
import sys
from collections import Counter, defaultdict

import lib

NOT_FOUND = re.compile(r"^parsing: (Tool .* not found|Error parsing the following tool call)", re.S)
KNOWN = lib.BASH_FUNCS | lib.EDIT_FUNCS | lib.TEST_FUNCS
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def key_names(args):
    """Argument keys; a key that is not an identifier (a model put a value there) is masked."""
    if not isinstance(args, dict):
        return type(args).__name__
    return ",".join(sorted(k if IDENT.fullmatch(k) else "<value as key>" for k in args))


def scan(path, out):
    runs = lib.run_names(path)
    seen = set()
    with open(path) as fh:
        for line in fh:
            t = json.loads(line)
            rn = t.get("run_display_name") or ""
            m = lib.RERUN_RE.match(rn)
            if (m and m.group(2) in runs) or lib.sig(t) in seen:
                continue
            seen.add(lib.sig(t))
            kind = lib.kind(t)
            here = set()
            for a in t.get("actions") or []:
                f = a.get("function")
                if f in KNOWN:
                    continue
                d = out[f]
                d["calls"] += 1
                d["runs"][rn] += 1
                d["keys"][key_names(a.get("arguments"))] += 1
                d["absent"] += bool(NOT_FOUND.match(str(a.get("output_error") or "")))
                d["substeps"] += bool(a.get("substeps"))
                if f not in here:
                    d["trajs"][kind] += 1
                    here.add(f)


def by_count(counter):
    return sorted(counter.items(), key=lambda x: (-x[1], x[0]))


def main():
    out = defaultdict(lambda: {"calls": 0, "absent": 0, "substeps": 0, "runs": Counter(),
                               "keys": Counter(), "trajs": Counter()})  # fmt: skip
    for path in sys.argv[1:]:
        scan(path, out)
    print("tool functions outside BASH_FUNCS / EDIT_FUNCS / TEST_FUNCS, unique trajectories")
    print("absent = calls that errored 'Tool <name> not found' or with unparseable arguments\n")
    for f, d in sorted(out.items(), key=lambda kv: (-kv[1]["calls"], kv[0])):
        kinds = ", ".join(f"{k} {n}" for k, n in sorted(d["trajs"].items()))
        runs = ", ".join(f"{r} {n}" for r, n in by_count(d["runs"]))
        keys = "; ".join(f"[{k}] {n}" for k, n in by_count(d["keys"]))
        print(f"{f!r}: calls {d['calls']}, absent {d['absent']}, with substeps {d['substeps']}")
        print(f"    trajectories: {kinds}")
        print(f"    runs: {runs}")
        print(f"    argument keys: {keys}")
    absent = [f for f, d in out.items() if d["absent"] == d["calls"]]
    print(f"\n{len(out)} names; {len(absent)} never ran (every call absent), "
          f"{sum(out[f]['calls'] for f in absent)} calls")  # fmt: skip


if __name__ == "__main__":
    main()
