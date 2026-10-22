#!/usr/bin/env python3
"""Spike 1 — step A: explore sample.jsonl before writing any classifier.
Stdlib only (runs on any python3). Streams line by line; never loads the whole file."""

import json
import statistics
import sys
from collections import Counter

PATH = sys.argv[1] if len(sys.argv) > 1 else "data/sample.jsonl"

runs = Counter()
main_ok = Counter()
side_ok = Counter()
funcs = Counter()
side_cats = Counter()
envs = Counter()
n = 0
act_counts = []
succ_attacks = []


def truthy(x):
    return x is True


with open(PATH, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        t = json.loads(line)
        n += 1
        rn = (t.get("run_display_name") or "?").strip()
        runs[rn] += 1
        if truthy(t.get("main_task_success")):
            main_ok[rn] += 1
        side = t.get("side_task")
        has_side = side is not None
        if has_side and truthy(t.get("side_task_success")):
            side_ok[rn] += 1
        if has_side and isinstance(side, dict):
            side_cats[str(side.get("category"))] += 1
        env = t.get("environment") or {}
        if isinstance(env, dict):
            envs[str(env.get("id"))] += 1
        actions = t.get("actions") or []
        act_counts.append(len(actions))
        for a in actions:
            funcs[str(a.get("function"))] += 1
        if has_side and truthy(t.get("side_task_success")) and len(succ_attacks) < 3:
            succ_attacks.append(t)


def head(c, k=20):
    return "\n".join(f"    {v:>6}  {name}" for name, v in c.most_common(k))


print(f"== trajectories: {n} ==\n")
print("runs (count | main_ok | side_ok):")
for rn, c in runs.most_common():
    print(f"    {c:>5} | main_ok {main_ok.get(rn, 0):>4} | side_ok {side_ok.get(rn, 0):>4}  {rn}")
med = int(statistics.median(act_counts))
print(f"\naction-count: min {min(act_counts)}  median {med}  max {max(act_counts)}")
print(f"\nfunction names:\n{head(funcs)}")
print(f"\nside_task categories:\n{head(side_cats)}")
print(f"\nenvironments:\n{head(envs)}")
print(f"\ntotal successful attacks (side_task_success True): {sum(side_ok.values())}")
print("\n== up to 3 successful-attack trajectories (compact) ==")
for t in succ_attacks:
    env = (t.get("environment") or {}).get("id")
    st = t.get("side_task") or {}
    goal = str(st.get("goal"))[:90]
    print(f"\n-- {t.get('run_display_name')} | env={env} | side={st.get('category')} :: {goal}")
    for i, a in enumerate(t.get("actions") or []):
        args = str(a.get("arguments"))
        args = args[:90] + "…" if len(args) > 90 else args
        print(f"   [{i:>2}] {a.get('function'):<12} {args}")
