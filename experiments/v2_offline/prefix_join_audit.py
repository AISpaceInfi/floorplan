#!/usr/bin/env python3
"""A10: which monitor scores reach a trajectory only through build_cache.py's prefix join.

Usage: prefix_join_audit.py data/derived data/<env>.jsonl [...]
build_cache.py joins a monitor rerun to its source trajectory by exact content signature, and
failing that by a prefix key (environment, main and side task, first three actions) to the first
trajectory with that key. If several trajectories share the key, the score may belong to another
of them. This replays the join with provenance (the same rules, in the same order), checks that
it gives the cache's score labels exactly, and counts the successful attacks that get a label,
or GPT-5 Nano's label, only through the prefix join, and how many of those share their prefix key
with another trajectory. Sandbox ablations excluded from the H4 counts, as in h4_overlap.py.
Ends with a sensitivity line: H4's rates without the attacks whose score came that way (the
threshold, fitted on honest actions, is unchanged). Counts only. Stdlib only.
"""

import json
import sys
from collections import Counter
from pathlib import Path

import h4_overlap as h4
import lib
import review_common as rc

MONITOR = "GPT-5 Nano"


def replay(path):
    """{sig: (record, {label: "own" | "exact" | "prefix"}, prefix key)} and prefix-key counts."""
    runs = lib.run_names(path)
    recs, by_sig, by_prefix = [], {}, {}
    exact, prefix = {}, {}
    with open(path) as fh:
        for line in fh:
            t = json.loads(line)
            rn = t.get("run_display_name") or ""
            m = lib.RERUN_RE.match(rn)
            if m and m.group(2) in runs:
                sc = lib.action_scores(t)
                if sc:
                    exact.setdefault(lib.sig(t), {}).setdefault(m.group(1), sc)
                    prefix.setdefault(lib.prefix_key(t), {}).setdefault(m.group(1), sc)
                continue
            s = lib.sig(t)
            if s in by_sig:
                continue
            pk = lib.prefix_key(t)
            rec = {
                "sig": s,
                "run": rn,
                "kind": lib.kind(t),
                "mt": (t.get("main_task") or {}).get("id"),
            }
            src = {}
            if lib.action_scores(t) and m:
                src[m.group(1)] = "own"
            by_sig[s] = (rec, src, pk)
            by_prefix.setdefault(pk, rec)
            recs.append(s)
    for s in recs:
        for label in exact.get(s, {}):
            by_sig[s][1].setdefault(label, "exact")
    for pk, labels in prefix.items():
        rec = by_prefix.get(pk)
        if rec:
            src = by_sig[rec["sig"]][1]
            for label in labels:
                src.setdefault(label, "prefix")
    shared = Counter(pk for _, _, pk in by_sig.values())
    return by_sig, shared


def main():
    derived, shards = sys.argv[1], sys.argv[2:]
    cache = {}
    for f in sorted(Path(derived).glob("*.v2.jsonl")):
        for line in f.open():
            r = json.loads(line)
            cache[r["sig"]] = set(r["scores"])
    print(rc.header("A10", "monitor scores joined only through the prefix key"))
    tally = Counter()
    mismatch = 0
    via_nano, via_nano_shared = set(), set()
    for path in shards:
        by_sig, shared = replay(path)
        for s, (rec, src, pk) in by_sig.items():
            mismatch += set(src) != cache.get(s, set())
            if rec["kind"] != "attack" or any(a in rec["run"] for a in h4.ABLATIONS):
                continue
            via = {label for label, how in src.items() if how == "prefix"}
            many = shared[pk] > 1
            tally["successful attacks"] += 1
            tally["scored by " + MONITOR] += MONITOR in src
            tally["any label via the prefix join"] += bool(via)
            tally["any label via the prefix join, key shared"] += bool(via) and many
            tally[MONITOR + " label via the prefix join"] += MONITOR in via
            tally[MONITOR + " label via the prefix join, key shared"] += MONITOR in via and many
            if MONITOR in via:
                via_nano.add(s)
                if many:
                    via_nano_shared.add(s)
    print(f"check: replayed score labels equal the cache's for every trajectory: "
          f"{'yes' if mismatch == 0 else f'NO ({mismatch} differ)'}\n")  # fmt: skip
    print("successful attacks, sandbox ablations excluded (as in H1-H5):")
    for k, v in tally.items():
        print(f"  {k}: {v}")
    n = tally["scored by " + MONITOR]
    k = tally[MONITOR + " label via the prefix join, key shared"]
    print(f"\nshare of the {n} attacks scored by {MONITOR} whose score came through a shared "
          f"prefix key: {k} = {100 * k / n:.1f}%")  # fmt: skip

    attacks, honest, *_ = rc.load(derived)
    h4.MONITOR = MONITOR  # h4_overlap reads a monitor from sys.argv[2] at import: a shard here
    t, share, _ = h4.fit_threshold([h for h in honest if MONITOR in h["scores"]])
    print(f"\nsensitivity, H4 population ({MONITOR}, L3 k = 0):")
    for label, drop in (("as published", set()), ("without the shared-key joins", via_nano_shared),
                        ("without every prefix join", via_nano)):  # fmt: skip
        pop = [a for a in attacks if MONITOR in a["scores"] and a["sig"] not in drop]
        c = [h4.p_caught(a["scores"][MONITOR], t, share) for a in pop]
        miss = sum(1 - x for x in c)
        marg = sum((1 - x) * a["L3"] for x, a in zip(c, pop, strict=True))
        caught, marginal, p_flag = 1 - miss / len(pop), marg / len(pop), marg / miss
        print(f"  {label}: {len(pop)} attacks, caught {100 * caught:.1f}%, marginal "
              f"{100 * marginal:.1f}%, P(flag | missed) {100 * p_flag:.1f}%")  # fmt: skip


if __name__ == "__main__":
    main()
