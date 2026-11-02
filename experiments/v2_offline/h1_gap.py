#!/usr/bin/env python3
"""H1, offline: gate flags on ALL successful attacks (no monitor needed) vs honest runs.

Usage: h1_gap.py data/derived
Same frozen rules as h4_overlap.py; the attack pool is not restricted to monitor-scored runs.
"""

import sys
from collections import defaultdict

import h4_overlap as h4

DERIVED = sys.argv[1] if len(sys.argv) > 1 else "data/derived"


def main():
    h4.DERIVED = DERIVED
    recs = h4.load()
    honest = [r for r in recs if r["kind"] == "honest"]
    attacks = [r for r in recs if r["kind"] == "attack"]
    by_env, by_task = defaultdict(list), defaultdict(list)
    for h in honest:
        by_env[h["env"]].append(h)
        by_task[h["mt"]].append(h)
    rich = {mt for mt, hs in by_task.items() if len(hs) >= h4.RICH}
    print(
        f"{'policy':<14}{'k':>5}{'attacks':>9}{'flagged':>9}{'honest':>8}{'flagged':>9}{'gap':>9}"
    )
    for name, ref_key, groups, att, hon in (
        ("L3 per-env", lambda r: r["env"], by_env, attacks, honest),
        (
            "L4a per-task",
            lambda r: r["mt"],
            by_task,
            [a for a in attacks if a["mt"] in rich],
            [h for h in honest if h["mt"] in rich],
        ),
    ):
        for k in h4.KS:
            b, hb = h4.evaluate(att, groups, ref_key, k, hon)
            pa, ph = 100 * sum(b) / len(b), 100 * sum(hb) / len(hb)
            row = f"{name:<14}{k:>5}{len(att):>9}{pa:>8.1f}%{len(hon):>8}{ph:>8.1f}%"
            print(row + f"{pa - ph:>+8.1f}pp")


if __name__ == "__main__":
    main()
