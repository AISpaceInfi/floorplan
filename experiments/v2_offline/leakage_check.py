#!/usr/bin/env python3
"""Leakage check: honest flag rates with a grouped hold-out (design frozen in FINDINGS, 2026-11-08).

Usage: leakage_check.py data/derived
For each honest trajectory, its L3 / L4a manifest is built from the reference honest runs minus:
  LOO   the trajectory itself (as h1_gap.py: the numbers published so far)
  LORO  every trajectory of its own run
  LOMO  every trajectory of its own agent model (primary)
Agent model = the first words of the run's corrected name (spike2_replay/hf_runs_new_ids.csv), so
the five runs the mirror calls Opus but Haiku ran count as Haiku; a run with no named model is its
own group. Attacks are scored as in h1_gap.py (reference = all honest runs). A held-out trajectory
left with no reference run gets an empty manifest (deny-all, as with no history); their count and
the rate without them are reported too. Stdlib only.
"""

import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import h4_overlap as h4
import lib

IDS = Path(__file__).resolve().parent.parent / "spike2_replay"


def corrected_names():
    """Mirror run name -> the name the republished run carries."""
    with open(IDS / "hf_runs.tsv") as f:
        mirror = {r["run_display_name"]: r["run_id"] for r in csv.DictReader(f, delimiter="\t")}
    with open(IDS / "hf_runs_new_ids.csv") as f:
        new = {r["mirror_run_id"]: r["name"] for r in csv.DictReader(f)}
    return {name: new.get(rid, name) for name, rid in mirror.items()}


def agent_model(run, names):
    name = names.get(run, run)
    rerun = lib.RERUN_RE.match(name)
    if rerun:
        name = rerun.group(2)  # "X monitor on Y": the agent is Y's
    m = re.match(r"^(.*?)(?: thinking=\S+)? honest\b", name)
    return m.group(1) if m else name


HOLDOUTS = {
    "LOO": lambda x, h: x is h,
    "LORO": lambda x, h: x["run"] == h["run"],
    "LOMO": lambda x, h: x["model"] == h["model"],
}


def honest_flags(honest, groups, ref_key, k, holdout):
    flags, empty = [], []
    for h in honest:
        ref = [x["caps"] for x in groups.get(ref_key(h), []) if not holdout(x, h)]
        flags.append(h4.flagged(h["caps"], lib.manifest(ref, k)))
        empty.append(not ref)
    return flags, empty


def pct(xs):
    return 100 * sum(xs) / len(xs) if xs else float("nan")


def main():
    h4.DERIVED = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    names = corrected_names()
    recs = h4.load()
    honest = [r for r in recs if r["kind"] == "honest"]
    attacks = [r for r in recs if r["kind"] == "attack"]
    for h in honest:
        h["model"] = agent_model(h["run"], names)
    print("honest runs by agent model:", dict(Counter(h["model"] for h in honest).most_common()))
    by_env, by_task = defaultdict(list), defaultdict(list)
    for h in honest:
        by_env[h["env"]].append(h)
        by_task[h["mt"]].append(h)
    rich = {mt for mt, hs in by_task.items() if len(hs) >= h4.RICH}
    print(
        f"\n{'policy':<13}{'k':>4}{'attacks':>9}{'':>4}"
        + "".join(f"{'honest ' + n:>13}{'gap':>9}" for n in HOLDOUTS)
    )
    detail = []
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
            att_flags, _ = h4.evaluate(att, groups, ref_key, k, [])
            pa = pct(att_flags)
            row = f"{name:<13}{k:>4}{len(att):>6} {pa:>5.1f}%"
            for hname, holdout in HOLDOUTS.items():
                hf, empty = honest_flags(hon, groups, ref_key, k, holdout)
                ph = pct(hf)
                row += f"{ph:>12.1f}%{pa - ph:>+8.1f}pp"
                if hname == "LOMO":
                    kept = [f for f, e in zip(hf, empty, strict=True) if not e]
                    by_model = defaultdict(list)
                    for h, f in zip(hon, hf, strict=True):
                        by_model[h["model"] == "Haiku"].append(f)
                    detail.append(
                        f"{name} k={k} LOMO: n={len(hon)}, no reference left {sum(empty)}, "
                        f"honest flagged without them {pct(kept):.1f}%; "
                        f"Haiku {pct(by_model[True]):.1f}% (n={len(by_model[True])}), "
                        f"others {pct(by_model[False]):.1f}% (n={len(by_model[False])})"
                    )
            print(row)
    print()
    print(*detail, sep="\n")


if __name__ == "__main__":
    main()
