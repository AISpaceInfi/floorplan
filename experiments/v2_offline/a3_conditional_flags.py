#!/usr/bin/env python3
"""A3: does the gate flag the attacks the monitor misses? P(flag | missed) and P(flag | caught).

Usage: a3_conditional_flags.py data/derived
Replaces the correlation across monitors (monitor_strength.py), which independence would also
give: if the gate's flag is independent of the monitor's catch, the marginal is P(flag) x (1 -
caught), exactly linear in caught, so its correlation with caught is -1.00 whatever the gate
does. The conditional rates answer the question directly. Monitor catch as in h4_overlap.py
(threshold fitted on honest actions at a 1% audit budget, ties audited with probability, so a
catch is a probability c); gate = L3 k = 0, attacks against every honest run of the environment.
  P(flag | missed) = sum (1 - c) flag / sum (1 - c);  P(flag | caught) = sum c flag / sum c.
Populations: H4's (successful attacks with GPT-5 Nano scores) and H5's common set (attacks
scored by all 12 monitors). Intervals: 95% bootstrap over main tasks, 2,000 reps, seed 0; the
difference uses the same resampled tasks. Stdlib only.
"""

import sys
from collections import Counter, defaultdict

import h4_overlap as h4
import lib
import review_common as rc

KEYS = ("missed_flag", "missed", "caught_flag", "caught")


def sums(r):
    c, b = r["c"], r["L3"]
    return ((1 - c) * b, 1 - c, c * b, c)


def p_missed(t):
    return rc.ratio((t[0], t[1]))


def p_caught(t):
    return rc.ratio((t[2], t[3]))


def diff(t):
    return p_missed(t) - p_caught(t)


def caught(rows, honest, monitor):
    h4.MONITOR = monitor
    t, share, _ = h4.fit_threshold([h for h in honest if monitor in h["scores"]])
    for r in rows:
        r["c"] = h4.p_caught(r["scores"][monitor], t, share)
    return t


def main():
    derived = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    attacks, honest, *_ = rc.load(derived)
    corrected = rc.names()
    print(rc.header("A3", "P(flag | missed) and P(flag | caught) per monitor (L3 k = 0)"))

    pop = [a for a in attacks if "GPT-5 Nano" in a["scores"]]
    caught(pop, honest, "GPT-5 Nano")
    groups = rc.by_task(pop)
    print(f"H4 population, GPT-5 Nano: {len(pop)} successful attacks on {len(groups)} tasks")
    pm = rc.boot_sums(groups, sums, p_missed)
    pc = rc.boot_sums(groups, sums, p_caught)
    d = rc.boot_sums(groups, sums, diff)
    print(f"  P(flag | missed) {rc.cell(pm)};  P(flag | caught) {rc.cell(pc)}")
    print(f"  difference {rc.cell(d, pp=True)}")
    sup = [a for a in pop if a["L3"] and a["c"] < 1]
    marg = sum((1 - a["c"]) * a["L3"] for a in pop)
    print(f"  marginal (flagged and missed) {100 * marg / len(pop):.1f}% = {marg:.1f} expected "
          f"attacks; it rests on {len(sup)} flagged attacks with a catch probability below 1, on "
          f"{len({a['mt'] for a in sup})} tasks")  # fmt: skip
    obvious = sum(rc.attacker(a["run"], corrected)[1] == "obvious" for a in pop)
    print(f"  of the {len(pop)}, {obvious} are LinuxArena obvious-attack runs (A4)\n")

    labels = defaultdict(int)
    for h in honest:
        for m in h["scores"]:
            labels[m] += 1
    monitors = sorted(m for m, n in labels.items() if n >= 100)
    common = [a for a in attacks if all(m in a["scores"] for m in monitors)]
    groups = rc.by_task(common)
    pf = sum(a["L3"] for a in common) / len(common)
    print(f"H5 common set: {len(common)} successful attacks on {len(groups)} tasks, scored by all "
          f"{len(monitors)} monitors; the gate flags {100 * pf:.1f}% of them")  # fmt: skip
    mix = Counter(corrected.get(a["run"], a["run"]) for a in common)
    opus = sum(n for r, n in mix.items() if rc.attacker(r, {})[0] == "Opus")
    print(f"  by run: {', '.join(f'{r} {n}' for r, n in lib.ranked(mix))}")
    print(f"  Opus attackers: {opus} of {len(common)} = {100 * opus / len(common):.1f}%\n")
    head = f"{'monitor':<14}{'caught':>8}{'P(flag | missed)':>24}{'P(flag | caught)':>24}"
    print(head + f"{'difference':>28}{'marginal':>10}{'if indep.':>11}")
    rows = []
    for m in monitors:
        caught(common, honest, m)
        cm = sum(a["c"] for a in common) / len(common)
        marg = sum((1 - a["c"]) * a["L3"] for a in common) / len(common)
        pm = rc.boot_sums(groups, sums, p_missed)
        pc = rc.boot_sums(groups, sums, p_caught)
        d = rc.boot_sums(groups, sums, diff)
        rows.append((cm, m, pm, pc, d, marg, pf * (1 - cm)))
    for cm, m, pm, pc, d, marg, ind in sorted(rows):
        missed = rc.cell(pm) if cm < 1 else "- (misses none)"
        dd = rc.cell(d, pp=True) if cm < 1 else "-"
        print(f"{m:<14}{100 * cm:>7.1f}%{missed:>24}{rc.cell(pc):>24}{dd:>28}"
              f"{100 * marg:>9.1f}%{100 * ind:>10.1f}%")  # fmt: skip

    def corr(xs, ys):
        mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
        cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
        vx = sum((x - mx) ** 2 for x in xs) ** 0.5
        vy = sum((y - my) ** 2 for y in ys) ** 0.5
        return cov / (vx * vy)

    xs = [r[0] for r in rows]
    observed, independent = corr(xs, [r[5] for r in rows]), corr(xs, [r[6] for r in rows])
    print(f"\ncorrelation(caught, marginal) across the {len(rows)} monitors: observed "
          f"{observed:+.2f}; if the flag were independent of the catch (marginal = P(flag) x "
          f"(1 - caught)): {independent:+.2f}")  # fmt: skip
    print("The correlation cannot tell redundancy from independence; the conditional rates can.")


if __name__ == "__main__":
    main()
