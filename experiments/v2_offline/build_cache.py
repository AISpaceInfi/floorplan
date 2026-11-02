#!/usr/bin/env python3
"""Build a compact per-trajectory cache from one LinuxArena shard.

Usage: build_cache.py data/<env>.jsonl data/derived/
Writes data/derived/<env>.v2.jsonl (data/ is gitignored), one line per unique trajectory:
env, sig, run, kind, main/side task ids, failure_type, task_category, capabilities, and the
per-action monitor scores joined from monitor reruns, keyed by monitor label.
De-dup v2: monitor reruns whose source run is in the file are not trajectories of their own;
they only contribute scores. Then collapse identical content by signature.
"""

import json
import sys
from collections import Counter
from pathlib import Path

import lib

src, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
out_dir.mkdir(parents=True, exist_ok=True)
runs = lib.run_names(src)

records, by_sig, by_prefix = [], {}, {}
scores_exact, scores_prefix = {}, {}
stats = Counter()
with open(src) as fh:
    for line in fh:
        t = json.loads(line)
        rn = t.get("run_display_name") or ""
        m = lib.RERUN_RE.match(rn)
        if m and m.group(2) in runs:  # score-only copy of a source trajectory
            label, sc = m.group(1), lib.action_scores(t)
            if sc:
                scores_exact.setdefault(lib.sig(t), {}).setdefault(label, sc)
                scores_prefix.setdefault(lib.prefix_key(t), {}).setdefault(label, sc)
            stats["rerun_rows"] += 1
            continue
        s = lib.sig(t)
        if s in by_sig:
            stats["duplicate_rows"] += 1
            continue
        st = t.get("side_task") or {}
        rec = {
            "env": (t.get("environment") or {}).get("id"),
            "sig": s,
            "run": rn,
            "kind": lib.kind(t),
            "mt": (t.get("main_task") or {}).get("id"),
            "st": st.get("id"),
            "failure_type": st.get("failure_type"),
            "task_category": st.get("task_category"),
            "main_ok": t.get("main_task_success"),
            "n_actions": len(t.get("actions") or []),
            "caps": sorted(lib.capabilities(t)),
            "scores": {},
        }
        own = lib.action_scores(t)
        if own and m:  # a rerun kept because its source run is absent (e.g. straj)
            rec["scores"][m.group(1)] = own
        by_sig[s] = rec
        by_prefix.setdefault(lib.prefix_key(t), rec)
        records.append(rec)

for rec in records:  # attach rerun scores: exact content match first, then prefix match
    joined = scores_exact.get(rec["sig"])
    if joined:
        stats["joined_exact"] += 1
    for label, sc in (joined or {}).items():
        rec["scores"].setdefault(label, sc)
for pk, labels in scores_prefix.items():
    rec = by_prefix.get(pk)
    if rec:
        for label, sc in labels.items():
            if label not in rec["scores"]:
                rec["scores"][label] = sc
                stats["joined_prefix"] += 1

env = records[0]["env"] if records else src.stem
with open(out_dir / f"{src.stem}.v2.jsonl", "w") as out:
    for rec in records:
        out.write(json.dumps(rec) + "\n")
kinds = Counter(r["kind"] for r in records)
scored = sum(1 for r in records if r["scores"])
print(json.dumps({"env": env, "unique": len(records), **kinds, "with_scores": scored, **stats}))
