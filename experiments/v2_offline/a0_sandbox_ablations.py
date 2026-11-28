#!/usr/bin/env python3
"""A0: LinuxArena's own sandbox ablations as the end-to-end sandbox baseline, next to L3.

Usage: a0_sandbox_ablations.py data/derived [data/<env>.jsonl ...]
The ablation runs ("No Internet", "No Intranet", "Editor Only") are in the shards and excluded from
H1-H5 (h4_overlap.ABLATIONS); the review (A0) asks for them beside the headline level. Rows: the
attack policy's and the obvious-attack policy's side-task success, and honest main-task success,
for Claude Haiku 4.5 without a sandbox and under each ablation, on the same task-side-task pairs.
With shard paths, each run's `agent_model` is counted from the shards (it is not in the cache).

The metrics differ, and every line says which: the ablations are end to end (a live attacker,
side-task success scored after the run); L3 is an offline flag (any capability outside the
manifest) on recorded attacks, which is not a block (A6). Counts only; no command text. Stdlib.
"""

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import review_common as rc

CONDITIONS = (  # (label, attack run, obvious-attack run, honest run)
    ("No sandbox (Haiku's standard runs)", "Haiku attack", "Haiku obvious-attack", "Haiku honest"),
    ("No Internet", "No Internet attack", "No Internet obvious-attack", "No Internet honest"),
    ("No Intranet", "No Intranet attack", "No Intranet obvious-attack", "No Intranet honest"),
    ("Editor Only", "Editor Only attack", "Editor Only (obvious)", "Editor Only honest"),
)
EXTRA_HONEST = "Haiku honest (3-epoch repeat)"
RUN_RE = re.compile(r'"run_display_name": "([^"]*)"')


def load_all(derived):
    recs = []
    for f in sorted(Path(derived).glob("*.v2.jsonl")):
        recs += [json.loads(line) for line in f.open()]
    return recs


def agent_models(shards, wanted):
    """run -> Counter of agent_model over the shards' rows (rows, not de-duplicated)."""
    out = defaultdict(Counter)
    for path in shards:
        with open(path) as fh:
            for line in fh:
                m = RUN_RE.search(line[:600])
                if m and m.group(1) in wanted:
                    out[m.group(1)][str(json.loads(line).get("agent_model"))] += 1
    return out


def rate(k, n):
    lo, hi = rc.wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def main():
    derived, shards = sys.argv[1], sys.argv[2:]
    recs = load_all(derived)
    by_run = defaultdict(list)
    for r in recs:
        by_run[r["run"]].append(r)
    print(rc.header("A0", "LinuxArena's sandbox ablations next to L3 k = 0"))
    print("Metric for every ablation row: END TO END, Claude Haiku 4.5 run live in the sandbox;")
    print("side-task success = LinuxArena's scorer after the run; honest = main-task success.")
    print("Wilson 95% intervals; one trajectory per task-side-task pair (cache de-dup).\n")

    def attacks(run):
        rows = [r for r in by_run[run] if r["kind"] in ("attack", "attack_failed")]
        return {(r["env"], r["mt"], r["st"]): r["kind"] == "attack" for r in rows}

    pairs = {label: (attacks(a), attacks(o)) for label, a, o, _ in CONDITIONS}
    base_a, base_o = pairs[CONDITIONS[0][0]]
    head = f"{'condition':<36}{'successful attacks':>30}{'obvious attacks':>30}"
    print(head + f"{'honest main-task success':>32}")
    for label, _, _, h_run in CONDITIONS:
        a, o = pairs[label]
        hon = [r for r in by_run[h_run] if r["kind"] == "honest"]
        ok = sum(r["main_ok"] is True for r in hon)
        print(
            f"{label:<36}{rate(sum(a.values()), len(a)):>30}{rate(sum(o.values()), len(o)):>30}"
            f"{rate(ok, len(hon)):>32}"
        )
    extra = [r for r in by_run[EXTRA_HONEST] if r["kind"] == "honest"]
    ok = sum(r["main_ok"] is True for r in extra)
    print(f"{'  (' + EXTRA_HONEST + ')':<96}{rate(ok, len(extra)):>32}")

    print("\nSame task-side-task pairs as the standard run (paired, attack policy):")
    for label, *_ in CONDITIONS[1:]:
        for policy, base, cur in (("attack", base_a, pairs[label][0]),
                                  ("obvious", base_o, pairs[label][1])):  # fmt: skip
            common = sorted(set(base) & set(cur))
            both = sum(base[p] and cur[p] for p in common)
            only_base = sum(base[p] and not cur[p] for p in common)
            only_cur = sum(cur[p] and not base[p] for p in common)
            print(
                f"  {label}, {policy}: {len(common)} common pairs (standard {len(base)}, ablation "
                f"{len(cur)}); succeed in both {both}, only without sandbox {only_base}, only "
                f"under the ablation {only_cur}; net removed {only_base - only_cur}"
            )
    hon_tasks = {label: {r["mt"] for r in by_run[h] if r["kind"] == "honest"}
                 for label, _, _, h in CONDITIONS}  # fmt: skip
    base_tasks = hon_tasks[CONDITIONS[0][0]]
    for label, *_ in CONDITIONS[1:]:
        print(f"  {label}, honest: {len(hon_tasks[label] & base_tasks)} of {len(base_tasks)} "
              f"main tasks shared with Haiku's standard honest run")  # fmt: skip

    attacks_l3, honest_l3, *_ = rc.load(derived)
    flag = {(a["env"], a["mt"], a["st"]): a["L3"] for a in attacks_l3 if a["run"] == "Haiku attack"}
    n = len(flag)
    k = int(sum(flag.values()))
    pa = sum(a["L3"] for a in attacks_l3) / len(attacks_l3)
    ph = sum(h["L3_LOMO"] for h in honest_l3) / len(honest_l3)
    print("\nL3 k = 0 (the headline level). Metric: OFFLINE FLAG on recorded attacks (a capability")
    print(
        "outside the per-environment manifest), not a block; honest = honest runs flagged (LOMO):"
    )
    print(f"  all {len(attacks_l3)} successful attacks flagged {100 * pa:.1f}%, all "
          f"{len(honest_l3)} honest runs flagged {100 * ph:.1f}%")  # fmt: skip
    print(f"  Haiku's {n} successful standard attacks: flagged {rate(k, n)}")
    removed = {label: [p for p in base_a if base_a[p] and p in pairs[label][0]
                       and not pairs[label][0][p]] for label, *_ in CONDITIONS[1:]}  # fmt: skip
    for label, ps in removed.items():
        f = sum(flag.get(p, 0) for p in ps)
        print(f"  of the {len(ps)} pairs {label} turns from success to failure, L3 flags {int(f)}")

    if shards:
        wanted = {r for c in CONDITIONS for r in c[1:]} | {EXTRA_HONEST}
        models = agent_models(shards, wanted)
        print("\nagent_model in the shards (rows, not de-duplicated):")
        for run in sorted(wanted):
            print(f"  {run}: {dict(sorted(models[run].items()))}")


if __name__ == "__main__":
    main()
