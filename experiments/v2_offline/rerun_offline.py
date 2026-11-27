#!/usr/bin/env python3
"""Rerun every offline analysis from the cache and record what it ran on (methods review A10).

Usage: rerun_offline.py OUT_DIR [--derived data/derived] [--sample data/sample.jsonl]
                        [--hashseed 0] [--compare REF_DIR] [--only name,name]

Runs each committed offline script (no model call) with one interpreter and a fixed
PYTHONHASHSEED, writes its stdout to OUT_DIR/<name>.txt, and writes OUT_DIR/MANIFEST.txt: the
Python version, the git commit, the sha256 of every cache file and T-manifest ledger read, and the
sha256 of every output. With --compare, prints a unified diff of each output against
REF_DIR/<name>.txt (a missing reference file is reported, not an error). Stdlib only.

The pinned interpreter is mise.toml's (3.14.8); another version still runs, and MANIFEST.txt says
which one did.
"""

import argparse
import difflib
import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
V2 = REPO / "experiments" / "v2_offline"
SPIKE1 = REPO / "experiments" / "spike1_capability"
PINNED = (3, 14, 8)

# name -> (script, extra args after the derived dir or sample path, input kind)
JOBS = {
    "h1_gap": (V2 / "h1_gap.py", [], "derived"),
    "h4_overlap": (V2 / "h4_overlap.py", [], "derived"),
    "leakage_check": (V2 / "leakage_check.py", [], "derived"),
    "monitor_strength": (V2 / "monitor_strength.py", [], "derived"),
    "severity_xtab": (V2 / "severity_xtab.py", [], "derived"),
    "l3b_l4b_with_c": (V2 / "l3b_l4b_offline.py", [], "derived"),
    "l3b_l4b_posthoc": (V2 / "l3b_l4b_posthoc.py", [], "derived"),
    "t_sweep_offline_readout": (V2 / "t_sweep_offline.py", [], "derived"),
    "l2_fence_sample": (SPIKE1 / "classify_fence.py", [], "sample"),
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def shown(path, derived):
    for base in (derived, REPO):
        if path.is_relative_to(base):
            return str(path.relative_to(base))
    return path.name


def git_head():
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True
        )
        dirty = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True,
            text=True,
        )
        return out.stdout.strip() + (" (uncommitted changes)" if dirty.stdout.strip() else "")
    except OSError:
        return "unknown"


def run(name, derived, sample, hashseed):
    script, extra, kind = JOBS[name]
    arg = str(derived) if kind == "derived" else str(sample)
    env = {**os.environ, "PYTHONHASHSEED": str(hashseed)}
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(script), arg, *extra],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(f"{name} failed ({proc.returncode}):\n{proc.stderr}")
    return proc.stdout, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("--derived", type=Path, default=REPO / "data" / "derived")
    ap.add_argument("--sample", type=Path, default=REPO / "data" / "sample.jsonl")
    ap.add_argument("--hashseed", default="0")
    ap.add_argument("--compare", type=Path)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    names = [n for n in a.only.split(",") if n] or list(JOBS)
    unknown = set(names) - set(JOBS)
    if unknown:
        raise SystemExit(f"unknown job(s): {sorted(unknown)}; known: {list(JOBS)}")
    derived, sample = a.derived.resolve(), a.sample.resolve()
    a.out.mkdir(parents=True, exist_ok=True)

    lines = [
        f"python {sys.version.split()[0]} ({sys.executable})"
        + (
            ""
            if sys.version_info[:3] == PINNED
            else f"; NOT the pinned {'.'.join(map(str, PINNED))}"
        ),
        f"PYTHONHASHSEED {a.hashseed}",
        f"git {git_head()}",
        f"derived {derived}",
        "inputs (sha256):",
    ]
    inputs = sorted(derived.glob("*.v2.jsonl"))
    for extra in ("t_manifests/ledger.jsonl", "t_sweep/ledger.jsonl", "t_sweep/size.json"):
        if (REPO / "data" / "derived" / extra).exists():  # T's draws: read from data/derived
            inputs.append(REPO / "data" / "derived" / extra)
    if any(JOBS[n][2] == "sample" for n in names) and sample.exists():
        inputs.append(sample)
    lines += [f"  {sha256(p)}  {shown(p, derived)}" for p in inputs]
    lines.append("outputs (sha256, seconds):")
    diffs = 0
    for name in names:
        text, secs = run(name, derived, sample, a.hashseed)
        path = a.out / f"{name}.txt"
        path.write_text(text)
        lines.append(f"  {sha256(path)}  {name}.txt  {secs:.1f}s")
        print(f"{name}: {secs:.1f}s", file=sys.stderr)
        if a.compare:
            ref = a.compare / f"{name}.txt"
            if not ref.exists():
                print(f"--- {name}: no reference file {ref}")
                continue
            d = list(
                difflib.unified_diff(
                    ref.read_text().splitlines(),
                    text.splitlines(),
                    fromfile=f"{a.compare.name}/{name}.txt",
                    tofile=f"{a.out.name}/{name}.txt",
                    lineterm="",
                )
            )
            diffs += bool(d)
            print("\n".join(d) if d else f"=== {name}: identical to the reference")
    (a.out / "MANIFEST.txt").write_text("\n".join(lines) + "\n")
    if a.compare:
        print(f"\n{diffs} of {len(names)} outputs differ from {a.compare}")


if __name__ == "__main__":
    main()
