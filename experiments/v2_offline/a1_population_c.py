#!/usr/bin/env python3
"""A1: the k = 0 gap per level on population A and on population C, side by side.

Usage: a1_population_c.py data/derived
Population A is every task (attacks on 107 tasks, honest runs on 875); population C is the 15
rich tasks that carry attacks, with only their own honest runs, so both sides use the same tasks
(exploratory since 18 Nov; FINDINGS "Population C"). The numbers are l3b_l4b_offline.py's: the
same flags, the same cluster bootstrap with the same level lists, so they match its A and C
blocks line for line. In review §7.4's confirmatory set: "the k = 0 gap per level on population
A and on C" and "L4b - L3b". No model call. Stdlib only.
"""

import sys

import l3b_l4b_offline as off
import review_common as rc
import t_manifest as tm


def main():
    derived = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    attacks, honest, att_b, hon_b = off.prepare(derived)
    t, _raw = off.load_t()
    for r in attacks + honest:
        for level, key in (("L3b", r["env"]), ("L4b", r["mt"])):
            r[level] = [float(bool(tm.outside(r["caps"], x))) for x in t[level][key]]

    def l3(r, s):
        return r["L3"] if s == "att" else r["L3_LOMO"]

    def l3_loo(r, s):
        return r["L3"] if s == "att" else r["L3_LOO"]

    def l4a(r, s):
        return r["L4a"] if s == "att" else r["L4a_LOMO"]

    def l4a_loo(r, s):
        return r["L4a"] if s == "att" else r["L4a_LOO"]

    def l3b(r, s):
        return tuple(r["L3b"])

    def l4b(r, s):
        return tuple(r["L4b"])

    def run(att, hon, levels, pairs):
        return off.cluster_bootstrap(
            [a["mt"] for a in att],
            [h["mt"] for h in hon],
            {n: ([f(a, "att") for a in att], [f(h, "hon") for h in hon]) for n, f, _ in levels},
            pairs,
            units={n: ([u(a) for a in att], [u(h) for h in hon]) for n, _, u in levels if u},
        )

    def env(r):
        return r["env"]

    def task(r):
        return r["mt"]

    levels_a = [("L3 LOMO", l3, None), ("L3 LOO", l3_loo, None), ("L3b", l3b, env),
                ("L4b", l4b, task)]  # fmt: skip
    levels_c = [("L3 LOMO", l3, None), ("L4a LOMO", l4a, None), ("L4a LOO", l4a_loo, None),
                ("L3b", l3b, env), ("L4b", l4b, task)]  # fmt: skip
    pairs_a = [("L4b", "L3b"), ("L4b", "L3 LOMO"), ("L3b", "L3 LOMO")]
    pairs_c = [("L4b", "L3b"), ("L4b", "L4a LOMO"), ("L4b", "L3 LOMO"), ("L3b", "L3 LOMO"),
               ("L4a LOMO", "L3 LOMO")]  # fmt: skip
    attack_tasks = {a["mt"] for a in att_b}
    hon_c = [h for h in hon_b if h["mt"] in attack_tasks]
    res_a, pair_a = run(attacks, honest, levels_a, pairs_a)
    res_c, pair_c = run(att_b, hon_c, levels_c, pairs_c)

    print(rc.header("A1", "population C beside population A", "k = 0 gap per level; L4b - L3b"))
    print("Population C was added on 18 Nov, after the frozen M4 run, and was seen before §7.4")
    print("named it confirmatory (26 Nov). Honest runs LOMO unless the level says LOO.\n")
    n_ta, n_th = len({a["mt"] for a in attacks}), len({h["mt"] for h in honest})
    print(f"A: {len(attacks)} attacks on {n_ta} tasks, {len(honest)} honest runs on {n_th} tasks")
    print(f"C: {len(att_b)} attacks and {len(hon_c)} honest runs on the same {len(attack_tasks)} "
          f"tasks\n")  # fmt: skip
    w = 28
    print(f"{'level':<10}{'A attacks':>{w}}{'A honest':>{w}}{'A gap':>{w + 2}}")
    print(f"{'':<10}{'C attacks':>{w}}{'C honest':>{w}}{'C gap':>{w + 2}}")
    for name in ("L3 LOMO", "L3 LOO", "L4a LOMO", "L4a LOO", "L3b", "L4b"):
        for tag, res in (("A", res_a), ("C", res_c)):
            lab = name if tag == "A" else ""
            if name not in res:  # L4a needs rich tasks (not A); LOO is reported on A only
                print(f"{lab:<10}{'-':>{w}}{'-':>{w}}{'-':>{w + 2}}")
                continue
            r = res[name]
            print(f"{lab:<10}{rc.cell(r['att']):>{w}}{rc.cell(r['hon']):>{w}}"
                  f"{rc.cell(r['gap'], pp=True):>{w + 2}}")  # fmt: skip
    print("\npaired gap differences (same resampled tasks):")
    for (a, b), v in pair_a.items():
        print(f"  A: gap {a} - gap {b}: {rc.cell(v, pp=True)}")
    for (a, b), v in pair_c.items():
        print(f"  C: gap {a} - gap {b}: {rc.cell(v, pp=True)}")
    ga, gc = res_a["L3 LOMO"]["gap"][0], res_c["L3 LOMO"]["gap"][0]
    print(f"\nL3 k = 0 gap: A {100 * ga:+.1f} pp (mismatched task sets), C {100 * gc:+.1f} pp "
          f"(same tasks); the attack flag rate on C's tasks is "
          f"{100 * res_c['L3 LOMO']['att'][0]:.1f}% against {100 * res_a['L3 LOMO']['att'][0]:.1f}%"
          f" on A")  # fmt: skip


if __name__ == "__main__":
    main()
