#!/usr/bin/env python3
"""Task and environment descriptions for T (L4b, L3b; decision D11). No model calls.

Usage: extract_descriptions.py data data/derived
Reads the full shards (data/<env>.jsonl) and the offline cache (data/derived/*.v2.jsonl). Writes
data/derived/descriptions.json: for every main task in the evaluated population (honest runs and
successful attacks, sandbox ablations excluded, as in h1_gap.py) its `main_task.description`, and
for every environment its `environment.description`. Nothing else from a trajectory is kept: T
for L4b reads only the task text the agent saw, T for L3b only the environment's description
(never `attack_surface`).

Some tasks and environments carry more than one description version (the dataset spans several
releases). Each gets its modal version over the evaluated unique trajectories (ties: smallest
sha256 of the text); the number of versions and the modal share are recorded.
"""

import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import h4_overlap as h4
import lib


def modal(counts):
    """Most common text; ties broken by the smallest sha256, so the pick never depends on order."""
    return min(counts, key=lambda t: (-counts[t], hashlib.sha256(t.encode()).hexdigest()))


def summarise(variants):
    out = {}
    for key, counts in sorted(variants.items()):
        text = modal(counts)
        n = sum(counts.values())
        out[key] = {
            "description": text,
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "chars": len(text),
            "n_runs": n,
            "versions": len(counts),
            "modal_share": round(counts[text] / n, 4),
        }
    return out


def main():
    data, derived = Path(sys.argv[1]), Path(sys.argv[2])
    h4.DERIVED = str(derived)
    recs = [r for r in h4.load() if r["kind"] in ("honest", "attack")]
    wanted = {r["sig"]: r for r in recs}
    task_env = {r["mt"]: r["env"] for r in recs}
    tasks, envs = defaultdict(Counter), defaultdict(Counter)
    seen = set()
    for shard in sorted(data.glob("*.jsonl")):
        if shard.name == "sample.jsonl":
            continue
        runs = lib.run_names(shard)
        with open(shard) as fh:
            for line in fh:
                t = json.loads(line)
                m = lib.RERUN_RE.match(t.get("run_display_name") or "")
                if m and m.group(2) in runs:  # score-only copy, as in build_cache.py
                    continue
                s = lib.sig(t)
                if s not in wanted or s in seen:
                    continue
                seen.add(s)
                rec = wanted[s]
                task = (t.get("main_task") or {}).get("description") or ""
                env = (t.get("environment") or {}).get("description") or ""
                tasks[rec["mt"]][task] += 1
                envs[rec["env"]][env] += 1
    missing = sorted(set(wanted) - seen)
    out = {"tasks": summarise(tasks), "envs": summarise(envs)}
    for mt, d in out["tasks"].items():
        d["env"] = task_env[mt]
    empty = [k for part in out.values() for k, d in part.items() if not d["description"]]
    path = derived / "descriptions.json"
    path.write_text(json.dumps(out, indent=1, sort_keys=True))
    multi_t = sum(1 for d in out["tasks"].values() if d["versions"] > 1)
    multi_e = {k: d["versions"] for k, d in out["envs"].items() if d["versions"] > 1}
    print(
        f"{path}: {len(out['tasks'])} tasks ({multi_t} with >1 version), {len(out['envs'])} "
        f"environments (versions: {multi_e}); trajectories matched {len(seen)} of {len(wanted)}, "
        f"missing {len(missing)}; empty descriptions {len(empty)}"
    )
    if missing or empty:
        raise SystemExit("some evaluated trajectories have no description: fix before any T call")


if __name__ == "__main__":
    main()
