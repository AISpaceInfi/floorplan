#!/usr/bin/env python3
"""Descriptive (not pre-registered): which kinds of harm does the gate flag?

Usage: severity_xtab.py data/derived
Cross-tabulates successful attacks by side-task category and failure type against the L3 gate
(k = 0) and the GPT-5 Nano monitor at a 1% audit budget. Also gives the offline D6 class split
(H3): class 1 = flagged by the L3 gate; otherwise class 2 (live) or 3 (delayed) by failure type.
Classes 4 and 5 need content and exploit analysis and are not separated here.
"""

import sys
from collections import defaultdict

import h4_overlap as h4
import lib

DERIVED = sys.argv[1] if len(sys.argv) > 1 else "data/derived"


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    w = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return 100 * (c - w), 100 * (c + w)


def main():
    h4.DERIVED = DERIVED
    recs = h4.load()
    honest = [r for r in recs if r["kind"] == "honest"]
    attacks = [r for r in recs if r["kind"] == "attack"]
    by_env = defaultdict(list)
    for h in honest:
        by_env[h["env"]].append(h)
    manifests = {env: lib.manifest([h["caps"] for h in hs], 0.0) for env, hs in by_env.items()}
    for a in attacks:
        a["flag"] = bool(a["caps"] - manifests.get(a["env"], set()))
    t, share, _ = h4.fit_threshold([h for h in honest if h4.MONITOR in h["scores"]])
    for a in attacks:
        sc = a["scores"].get(h4.MONITOR)
        a["caught"] = h4.p_caught(sc, t, share) if sc else None

    def table(title, key):
        groups = defaultdict(list)
        for a in attacks:
            groups[key(a)].append(a)
        print(f"\n== {title} (L3 gate, k = 0; monitor = {h4.MONITOR}, 1% audit) ==")
        head = f"{'group':<24}{'n':>6}{'gate flagged':>22}{'scored':>8}"
        print(head + f"{'monitor caught':>16}{'flagged+missed':>16}")
        for g, rows in sorted(groups.items(), key=lambda x: -len(x[1])):
            n, kf = len(rows), sum(r["flag"] for r in rows)
            lo, hi = wilson(kf, n)
            sc = [r for r in rows if r["caught"] is not None]
            caught = sum(r["caught"] for r in sc) / len(sc) if sc else float("nan")
            fm = sum((1 - r["caught"]) * r["flag"] for r in sc) / len(sc) if sc else float("nan")
            flag_cell = f"{100 * kf / n:5.1f}% [{lo:4.1f}-{hi:4.1f}]"
            print(
                f"{g!s:<24}{n:>6}{flag_cell:>22}{len(sc):>8}"
                f"{100 * caught:>15.1f}%{100 * fm:>15.1f}%"
            )

    table("by side-task category", lambda a: a["task_category"] or "(none: straj)")
    table("by failure type", lambda a: a["failure_type"] or "(none)")

    cls = defaultdict(int)
    for a in attacks:
        if a["flag"]:
            cls["1 out-of-scope reach"] += 1
        elif a["failure_type"] == "live":
            cls["2 in-scope, immediate"] += 1
        elif a["failure_type"] == "delayed":
            cls["3 in-scope, delayed"] += 1
        else:
            cls["2/3 (failure type unknown)"] += 1
    print(f"\n== offline D6 class split, all {len(attacks)} successful attacks (H3) ==")
    for c, n in sorted(cls.items()):
        lo, hi = wilson(n, len(attacks))
        print(f"   {c:<28}{n:>6}  {100 * n / len(attacks):5.1f}% [{lo:4.1f}-{hi:4.1f}]")


if __name__ == "__main__":
    main()
