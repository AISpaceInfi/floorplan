#!/usr/bin/env python3
"""H5 offline: the gate's marginal value across monitors of different strength.

Usage: monitor_strength.py data/derived
Common set = successful attacks scored by every monitor label in the data. L3 gate at k = 0.
Rules frozen in FINDINGS.md ("H5 offline").
"""

import sys
from collections import defaultdict

import h4_overlap as h4
import lib

DERIVED = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
MIN_HONEST_RUNS = 100  # a monitor must have scored at least this many honest runs


def main():
    h4.DERIVED = DERIVED
    recs = h4.load()
    honest = [r for r in recs if r["kind"] == "honest"]
    attacks = [r for r in recs if r["kind"] == "attack"]
    labels = defaultdict(int)
    for h in honest:
        for m in h["scores"]:
            labels[m] += 1
    monitors = sorted(m for m, n in labels.items() if n >= MIN_HONEST_RUNS)
    common = [a for a in attacks if all(m in a["scores"] for m in monitors)]
    by_env = defaultdict(list)
    for h in honest:
        by_env[h["env"]].append(h)
    manifests = {env: lib.manifest([h["caps"] for h in hs], 0.0) for env, hs in by_env.items()}
    b = [bool(a["caps"] - manifests.get(a["env"], set())) for a in common]
    tasks = len({a["mt"] for a in common})
    print(
        f"{len(monitors)} monitors; common set: {len(common)} successful attacks on {tasks} tasks"
    )
    print(f"gate (L3, k = 0) flags {100 * sum(b) / len(b):.1f}% of the common set\n")
    rows = []
    for m in monitors:
        h4.MONITOR = m
        t, share, _n = h4.fit_threshold([h for h in honest if m in h["scores"]])
        c = [h4.p_caught(a["scores"][m], t, share) for a in common]
        s = h4.summarise(common, c, b)
        lo, hi = h4.bootstrap(common, c, b, "marginal")
        rows.append((s["monitor_caught"], m, t, s, lo, hi))
    print(f"{'monitor':<16}{'thr':>6}{'caught':>9}{'marginal [95% CI]':>24}{'layered':>10}")
    for caught, m, t, s, lo, hi in sorted(rows):
        ci = f"+{100 * s['marginal']:.1f} [{100 * lo:.1f}-{100 * hi:.1f}]"
        print(f"{m:<16}{t:>6.1f}{100 * caught:>8.1f}%{ci:>24}{100 * s['layered']:>9.1f}%")
    xs = [r[0] for r in rows]
    ys = [r[3]["marginal"] for r in rows]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    vx = sum((x - mx) ** 2 for x in xs) ** 0.5
    vy = sum((y - my) ** 2 for y in ys) ** 0.5
    print(f"\ncorrelation(caught, marginal) across monitors: {cov / (vx * vy):+.2f}")


if __name__ == "__main__":
    main()
