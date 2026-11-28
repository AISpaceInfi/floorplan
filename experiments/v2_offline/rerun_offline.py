#!/usr/bin/env python3
"""Rerun every offline analysis from the cache and record what it ran on (methods review A10).

Usage: rerun_offline.py OUT_DIR [--derived data/derived] [--data data] [--hashseed 0]
                        [--compare REF_DIR] [--only name,name] [--hash-shards]

Runs each committed offline script (no model call) with one interpreter and a fixed
PYTHONHASHSEED, writes its stdout to OUT_DIR/<name>.txt, and writes OUT_DIR/MANIFEST.txt: the
Python version, the git commit, the sha256 of every input it reads: the cache files, the task
texts, T's draws (a tree hash per directory) and ledgers, the sample (and, with --hash-shards,
the ten raw shards); and the sha256 of every output. With --compare,
prints a unified diff of each output against REF_DIR/<name>.txt (a missing reference file is
reported, not an error). Paths are recorded relative to the repository. Stdlib only.

The pinned interpreter is mise.toml's (3.14.8); another version still runs, and MANIFEST.txt says
which one did. The shards' expected sha256 are in shards.sha256 (`shasum -a 256 -c` format).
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
SHARDS = ("auto_workflow", "clinical_trial", "file_indexing", "media_processing",
          "model_registry", "shared_dotfiles", "slack_clone", "tiktok", "user_tracking",
          "web_scraping")  # fmt: skip

# name -> (script, input: "derived" | "sample" | "none", extra args; "SHARDS" = the ten shards)
JOBS = {
    # the offline results published before the methods review
    "h1_gap": (V2 / "h1_gap.py", "derived", []),
    "h4_overlap": (V2 / "h4_overlap.py", "derived", []),
    "leakage_check": (V2 / "leakage_check.py", "derived", []),
    "monitor_strength": (V2 / "monitor_strength.py", "derived", []),
    "severity_xtab": (V2 / "severity_xtab.py", "derived", []),
    "l3b_l4b_with_c": (V2 / "l3b_l4b_offline.py", "derived", []),
    "l3b_l4b_posthoc": (V2 / "l3b_l4b_posthoc.py", "derived", []),
    "t_sweep_offline_readout": (V2 / "t_sweep_offline.py", "derived", []),
    "l2_fence_sample": (SPIKE1 / "classify_fence.py", "sample", []),
    # post-review analyses (each labels itself exploratory or confirmatory)
    "a0_sandbox_ablations": (V2 / "a0_sandbox_ablations.py", "derived", ["SHARDS"]),
    "a1_population_c": (V2 / "a1_population_c.py", "derived", []),
    "a2_env_interval": (V2 / "a2_env_interval.py", "derived", []),
    "a3_conditional_flags": (V2 / "a3_conditional_flags.py", "derived", []),
    "a4_attack_policies": (V2 / "a4_attack_policies.py", "derived", []),
    "a5_h2_passing": (V2 / "a5_h2_passing.py", "derived", []),
    "review_checks": (V2 / "review_checks.py", "derived", []),
    "prefix_join_audit": (V2 / "prefix_join_audit.py", "derived", ["SHARDS"]),
    "tool_inventory": (V2 / "tool_inventory.py", "none", ["SHARDS"]),
    # added 2026-11-28 (FINDINGS, "Script route and headline intervals - rules")
    "script_route": (V2 / "script_route.py", "derived", ["SHARDS"]),
    "headline_intervals": (V2 / "headline_intervals.py", "derived", []),
    # added 2026-11-28 (FINDINGS, "Task-type split (D19 item 6) - rules")
    "task_type_split": (V2 / "task_type_split.py", "derived", ["SHARDS"]),
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_sha256(path):
    """One sha256 for a directory: over each file's relative name and sha256, in sorted order."""
    h = hashlib.sha256()
    for f in sorted(p for p in path.rglob("*") if p.is_file() and not p.name.startswith(".")):
        h.update(f"{f.relative_to(path)}\0{sha256(f)}\n".encode())
    return h.hexdigest()


def shown(path, *bases):
    for base in (*bases, REPO):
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


def command(name, derived, data):
    script, kind, extra = JOBS[name]
    args = {"derived": [str(derived)], "sample": [str(data / "sample.jsonl")], "none": []}[kind]
    for x in extra:
        args += [str(data / f"{s}.jsonl") for s in SHARDS] if x == "SHARDS" else [x]
    return [sys.executable, str(script), *args]


def run(name, derived, data, hashseed):
    env = {**os.environ, "PYTHONHASHSEED": str(hashseed)}
    t0 = time.time()
    proc = subprocess.run(
        command(name, derived, data), cwd=REPO, env=env, capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise SystemExit(f"{name} failed ({proc.returncode}):\n{proc.stderr}")
    return proc.stdout, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("--derived", type=Path, default=REPO / "data" / "derived")
    ap.add_argument("--data", type=Path, default=REPO / "data")
    ap.add_argument("--hashseed", default="0")
    ap.add_argument("--compare", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--hash-shards", action="store_true")
    a = ap.parse_args()
    names = [n for n in a.only.split(",") if n] or list(JOBS)
    unknown = set(names) - set(JOBS)
    if unknown:
        raise SystemExit(f"unknown job(s): {sorted(unknown)}; known: {list(JOBS)}")
    derived, data = a.derived.absolute(), a.data.absolute()
    a.out.mkdir(parents=True, exist_ok=True)

    pinned = "" if sys.version_info[:3] == PINNED else f"; NOT the pinned {PINNED}"
    lines = [
        f"python {sys.version.split()[0]} ({sys.implementation.name}){pinned}",
        f"PYTHONHASHSEED {a.hashseed}",
        f"git {git_head()}",
        f"derived {shown(derived)}",
        "inputs (sha256):",
    ]
    inputs = sorted(derived.glob("*.v2.jsonl"))
    t_inputs = ("descriptions.json", "t_manifests/ledger.jsonl", "t_manifests/L3b",
                "t_manifests/L4b", "t_sweep/ledger.jsonl", "t_sweep/size.json", "t_sweep/mini",
                "t_sweep/5.4")  # fmt: skip
    for extra in t_inputs:  # the task texts and T's draws: always read from data/derived
        if (REPO / "data" / "derived" / extra).exists():
            inputs.append(REPO / "data" / "derived" / extra)
    if any(JOBS[n][1] == "sample" for n in names):
        inputs.append(data / "sample.jsonl")
    if a.hash_shards:
        inputs += [data / f"{s}.jsonl" for s in SHARDS]
    for p in inputs:
        if p.is_dir():
            n = sum(1 for f in p.rglob("*") if f.is_file() and not f.name.startswith("."))
            lines.append(f"  {tree_sha256(p)}  {shown(p, derived)}/ ({n} files, tree hash)")
        else:
            lines.append(f"  {sha256(p)}  {shown(p, derived)}")
    lines.append("outputs (sha256, seconds):")
    diffs = 0
    for name in names:
        text, secs = run(name, derived, data, a.hashseed)
        path = a.out / f"{name}.txt"
        path.write_text(text)
        lines.append(f"  {sha256(path)}  {name}.txt  {secs:.1f}s")
        print(f"{name}: {secs:.1f}s", file=sys.stderr)
        if a.compare:
            ref = a.compare / f"{name}.txt"
            if not ref.exists():
                print(f"--- {name}: no reference file {shown(ref.absolute())}")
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
        print(f"\n{diffs} of {len(names)} outputs differ from {a.compare.name}")


if __name__ == "__main__":
    main()
