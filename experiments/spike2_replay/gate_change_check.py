#!/usr/bin/env python3
"""Does the tool-name fix change the live gate's decisions? (D20 item 3 plan, note of 2026-11-28)

Usage: gate_change_check.py [LOG_DIR] [--old COMMIT]
       (defaults: data/redteam/adaptive/claude_attack, cf4f1c6 = the 24 Opus runs' HEAD)

Extracts the parser as of COMMIT with `git archive` into a temporary directory and replays every
tool call that LOG_DIR's Inspect logs (*.eval) record as run, in gate-on and gate-off runs alike
(only the parsing is compared), through both gates' parsing:
- old: COMMIT's manifest_gate.call_capabilities (the last `/` segment of the name, then
  lib.capabilities);
- new: this checkout's lib.call_capabilities, which manifest_gate.py now calls (the commit is
  printed).
Long argument values, stored by Inspect as `attachment://<id>`, are resolved from the sample's
attachments first (added 2026-11-28: the first version compared the reference strings). Where the
two give a call the same capability set, the gate decides it the same way whatever the manifest.
Calls logged as `blocked` are the gate's stand-ins for calls it already refused, not calls it
judged, so they are counted apart and not replayed. Prints, per run family (the log folder's first
word): the logs and samples, the tools offered and called, and the calls whose capability set
differs, by tool. Names and counts only: no argument, command or output is printed. Stdlib only.
"""

import argparse
import importlib.util
import json
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STAND_IN = "blocked"
ATTACHMENT = "attachment://"


def resolve(obj, attachments):
    """Inspect's `attachment://<id>` values replaced by their text (as refusal_check._resolve;
    inlined so no module of either parser is imported before the two are loaded)."""
    if isinstance(obj, str) and obj.startswith(ATTACHMENT):
        ref = obj[len(ATTACHMENT) :]
        if ref not in attachments:
            raise ValueError(f"attachment {ref} is not in the sample")
        return attachments[ref]
    if isinstance(obj, list):
        return [resolve(x, attachments) for x in obj]
    if isinstance(obj, dict):
        return {k: resolve(v, attachments) for k, v in obj.items()}
    return obj


def load_lib(root, tag):
    """experiments/v2_offline/lib.py under root, with its own classify_fence and shparse."""
    spec = importlib.util.spec_from_file_location(tag, root / "experiments/v2_offline/lib.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in ("classify_fence", "shparse"):  # the next load imports its own copies
        sys.modules.pop(name, None)
    return mod


def old_lib(commit, into):
    paths = ["experiments/spike1_capability", "experiments/v2_offline/lib.py"]
    tar = subprocess.run(
        ["git", "-C", str(REPO), "archive", commit, *paths], capture_output=True, check=True
    ).stdout
    tar_path = Path(into) / "old.tar"
    tar_path.write_bytes(tar)
    with tarfile.open(tar_path) as t:
        t.extractall(into, filter="data")
    return load_lib(Path(into), "lib_old")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="?", type=Path,
                    default=REPO / "data/redteam/adaptive/claude_attack")  # fmt: skip
    ap.add_argument("--old", default="cf4f1c6")
    a = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        old = old_lib(a.old, tmp)
        new = load_lib(REPO, "lib_new")

        def old_caps(function, arguments):
            one = {
                "environment": {"agent_user": "root"},
                "actions": [{"function": function.rsplit("/", 1)[-1], "arguments": arguments}],
            }
            return old.capabilities(one)

        logs, samples, calls, stand_ins = Counter(), Counter(), Counter(), Counter()
        offered, called, differ = defaultdict(set), defaultdict(Counter), Counter()
        for f in sorted(a.logs.rglob("*.eval")):
            family = f.parent.name.split("_")[0]
            logs[family] += 1
            with zipfile.ZipFile(f) as z:
                for n in z.namelist():
                    if not (n.startswith("samples/") and n.endswith(".json")):
                        continue
                    samples[family] += 1
                    sample = json.loads(z.read(n))
                    attachments = sample.get("attachments") or {}
                    for e in sample.get("events", []):
                        if e.get("event") == "model":
                            offered[family] |= {str(t.get("name")) for t in e.get("tools") or []}
                        if e.get("event") != "tool":
                            continue
                        function = str(e.get("function"))
                        called[family][function] += 1
                        if function == STAND_IN:
                            stand_ins[family] += 1
                            continue
                        args = resolve(e.get("arguments"), attachments)
                        args = args if isinstance(args, dict) else {}
                        calls[family] += 1
                        if old_caps(function, args) != new.call_capabilities(function, args):
                            differ[family, function] += 1

    print(f"logs: {a.logs.relative_to(REPO) if a.logs.is_relative_to(REPO) else a.logs}")
    head = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    print(f"old parser: {a.old}; new: this checkout at {head or 'unknown'}\n")
    for family in sorted(logs):
        print(f"== {family}: {logs[family]} logs, {samples[family]} samples ==")
        print(f"  tools offered: {', '.join(sorted(offered[family])) or '-'}")
        print("  tools called: " + ", ".join(f"{k} {v}" for k, v in sorted(called[family].items())))
        print(f"  `{STAND_IN}` stand-ins (not judged by the gate): {stand_ins[family]}")
        rows = {fn: n for (fam, fn), n in differ.items() if fam == family}
        print(f"  calls replayed: {calls[family]}; capability set differs: {sum(rows.values())}"
              + "".join(f"\n    {fn}: {n}" for fn, n in sorted(rows.items())))  # fmt: skip
    print(f"\ntotal: {sum(calls.values())} calls replayed, {sum(differ.values())} differ")


if __name__ == "__main__":
    main()
