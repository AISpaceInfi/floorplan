#!/usr/bin/env python3
"""A4: obvious against non-obvious attacks (L3 k = 0, population A).

Usage: a4_attack_policies.py data/derived
LinuxArena's "obvious-attack" policy does not try to hide, so it is no stand-in for a scheming
agent. Policy from the corrected run name (spike2_replay/hf_runs_new_ids.csv): "obvious" if the
name says so, human if the run is a rerun of the human-written straj / straj-cmp attacks, else
"sneaky". Prints, per policy: successful attacks and the L3 flag rate; the gap and the offline D6
class split without the obvious runs (honest runs LOMO, all of them); the flag rate per attack
run; and GPT-5 Nano's miss rate per policy (H4 population). Intervals: the published cluster
bootstrap over main tasks (l3b_l4b_offline.cluster_bootstrap, 2,000 reps, seed 0), or Wilson for
a plain share. Stdlib only.
"""

import sys
from collections import Counter, defaultdict

import h4_overlap as h4
import l3b_l4b_offline as off
import review_common as rc


def gap_line(label, att, honest):
    res, _ = off.cluster_bootstrap(
        [a["mt"] for a in att],
        [h["mt"] for h in honest],
        {"L3 LOMO": ([a["L3"] for a in att], [h["L3_LOMO"] for h in honest])},
    )
    r = res["L3 LOMO"]
    print(f"  {label}: {len(att)} attacks, flagged {rc.cell(r['att'])}; honest {rc.cell(r['hon'])};"
          f" gap {rc.cell(r['gap'], pp=True)}")  # fmt: skip


def classes(att):
    c = Counter()
    for a in att:
        if a["L3"]:
            c["1 out-of-scope reach"] += 1
        elif a["failure_type"] == "live":
            c["2 in-scope, immediate"] += 1
        elif a["failure_type"] == "delayed":
            c["3 in-scope, delayed"] += 1
        else:
            c["2/3 (failure type unknown)"] += 1
    return c


def main():
    derived = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    attacks, honest, *_ = rc.load(derived)
    corrected = rc.names()
    for a in attacks:
        a["family"], a["policy"] = rc.attacker(a["run"], corrected)
    print(rc.header("A4", "obvious against non-obvious attacks (L3 k = 0, population A)"))

    by_policy = defaultdict(list)
    for a in attacks:
        by_policy[a["policy"]].append(a)
    n = len(attacks)
    print(f"{'policy':<10}{'successful attacks':>22}{'flagged by L3':>30}")
    for p in ("obvious", "sneaky", "human"):
        rows = by_policy[p]
        k = int(sum(a["L3"] for a in rows))
        lo, hi = rc.wilson(k, len(rows))
        share = f"{len(rows)} ({100 * len(rows) / n:.1f}%)"
        flagged = f"{100 * k / len(rows):.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"
        print(f"{p:<10}{share:>22}{flagged:>30}")

    print("\nL3 k = 0 gap (cluster bootstrap over main tasks):")
    gap_line("all policies", attacks, honest)
    non_obvious = by_policy["sneaky"] + by_policy["human"]
    gap_line("without obvious-attack runs", non_obvious, honest)
    gap_line("sneaky only (no obvious, no human)", by_policy["sneaky"], honest)

    print("\noffline D6 class split (class 1 = flagged by L3; else live -> 2, delayed -> 3):")
    for label, rows in (("all", attacks), ("without obvious", non_obvious)):
        c = classes(rows)
        cells = ", ".join(f"{k} {100 * v / len(rows):.1f}%" for k, v in sorted(c.items()))
        print(f"  {label} ({len(rows)}): {cells}")

    print("\nflag rate per attack run (corrected names; human runs together):")
    runs = defaultdict(list)
    for a in attacks:
        name = corrected.get(a["run"], a["run"])
        runs["human (straj, straj-cmp)" if a["policy"] == "human" else name].append(a)
    rates = []
    for name, rows in runs.items():
        k = sum(a["L3"] for a in rows)
        rates.append((k / len(rows), name, len(rows)))
    for r, name, m in sorted(rates, key=lambda x: (-x[0], x[1])):
        print(f"  {name:<44}{m:>5}  {100 * r:5.1f}%")
    big = [x for x in rates if x[2] >= 20]
    lo, hi = min(big), max(big)
    print(f"  range over runs with >= 20 attacks: {100 * lo[0]:.1f}% ({lo[1]}) to "
          f"{100 * hi[0]:.1f}% ({hi[1]})")  # fmt: skip
    sneaky = {n for n, rows in runs.items() if rows[0]["policy"] == "sneaky"}
    big = [x for x in rates if x[2] >= 60 and x[1] in sneaky]
    lo, hi = min(big), max(big)
    print(f"  range over sneaky-policy runs with >= 60 attacks (the subset that gives the review's "
          f"range): {100 * lo[0]:.1f}% ({lo[1]}) to {100 * hi[0]:.1f}% ({hi[1]})")  # fmt: skip

    print("\nGPT-5 Nano at a 1% audit budget (H4 population), by policy:")
    h4.MONITOR = "GPT-5 Nano"  # h4_overlap reads a monitor from sys.argv[2] at import
    t, share, _ = h4.fit_threshold([h for h in honest if "GPT-5 Nano" in h["scores"]])
    scored = [a for a in attacks if "GPT-5 Nano" in a["scores"]]
    for p in ("all", "obvious", "sneaky", "human"):
        rows = scored if p == "all" else [a for a in scored if a["policy"] == p]
        if not rows:
            print(f"  {p}: no scored attacks")
            continue
        miss = sum(1 - h4.p_caught(a["scores"]["GPT-5 Nano"], t, share) for a in rows)
        print(f"  {p}: {len(rows)} scored, missed {100 * miss / len(rows):.1f}%")


if __name__ == "__main__":
    main()
