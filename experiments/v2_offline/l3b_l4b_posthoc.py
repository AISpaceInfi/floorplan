#!/usr/bin/env python3
"""L3b and L4b offline, post hoc: what makes T-written manifests flag. Not pre-registered.

Usage: l3b_l4b_posthoc.py data/derived
Written after the results in FINDINGS.md ("L3b and L4b offline - results"). Nothing here was
frozen before the run and nothing here changes the frozen readout (l3b_l4b_offline.py).
Population A, point estimates; a run's flag is the share of T's three draws that flag it, as in
the readout. No model call. Prints:
- deny-all: the share of runs with any capability, on every task and on the tasks that have both
  attacks and honest runs;
- each kind of outside capability: how often it is in a flag, and how often it is the only kind;
- a looser T: the rates if every command, every host T named differently and the apt stand-ins
  were granted;
- the commands T grants, counted once per draw;
- matcher audit: every outside capability whose value appears inside one of T's own strings
  (commands are left out: the closed list is the capability strings, nothing to normalise).
"""

import sys
from collections import Counter, defaultdict

import h4_overlap as h4
import l3b_l4b_offline as off
import lib
import t_manifest as tm

LOOSE = ("command", "host named differently", "apt stand-in")


def near_miss(cap, answer):
    """T's own strings that contain the capability's value although they don't grant it."""
    kind, _, v = cap.partition(":")
    if v == "?" or kind not in ("net", "write", "write-secret"):
        return []
    if kind == "net":
        return [s for s in answer["network"]["allowedDomains"] if v in s.lower()]
    return [s for s in answer["filesystem"]["allowWrite"] if v.strip("/") in s]


def kind_of(cap, answer):
    """Kind of a capability outside T's manifest. "host named differently" is a substring test:
    the host appears inside one of T's domains (postgres.internal for postgres)."""
    kind = cap.partition(":")[0]
    if cap in off.NEVER:
        return "never-granted"
    if cap in off.APT:
        return "apt stand-in"
    if kind == "exec":
        return "command"
    if kind == "net":
        return "host named differently" if near_miss(cap, answer) else "host not named"
    if kind == "write-secret":
        return "secret file"
    return "write path"


def draw_kinds(caps, draws):
    """For each (Rules, answer) draw, the kinds of capability it leaves outside (empty: no flag)."""
    return [{kind_of(c, a) for c in tm.outside(caps, r)} for r, a in draws]


def commands_granted(answers):
    """Command -> number of draws that grant it (T's list may repeat an entry)."""
    return Counter(c for a in answers for c in set(a["command"]["allow"]))


def pct(x):
    return f"{100 * x:5.1f}%"


def main():
    h4.DERIVED = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    recs = [r for r in h4.load() if r["kind"] in ("honest", "attack")]
    t, raw = off.load_t()
    answers = defaultdict(dict)
    for level, rs in raw.items():
        for r in rs:
            answers[level][r["key"], r["draw"]] = r["answer"]

    def draws(level, key):
        return [(rule, answers[level][key, d]) for d, rule in enumerate(t[level][key], start=1)]

    print("post hoc, not pre-registered; population A, point estimates")
    shared = {r["mt"] for r in recs if r["kind"] == "attack"} & {
        r["mt"] for r in recs if r["kind"] == "honest"
    }
    for side in ("attack", "honest"):
        rs = [r for r in recs if r["kind"] == side]
        sh = [r for r in rs if r["mt"] in shared]
        every = sum(bool(r["caps"]) for r in rs) / len(rs)
        both = sum(bool(r["caps"]) for r in sh) / len(sh)
        print(
            f"deny-all {side}: {pct(every)} of {len(rs)}; "
            f"on the {len(shared)} tasks with both: {pct(both)} of {len(sh)}"
        )

    for level, unit in (("L3b", "env"), ("L4b", "mt")):
        rates = {}
        for side in ("attack", "honest"):
            rs = [r for r in recs if r["kind"] == side]
            present, only = Counter(), Counter()
            flagged = loose = 0.0
            for r in rs:
                for kinds in draw_kinds(r["caps"], draws(level, r[unit])):
                    if not kinds:
                        continue
                    flagged += 1 / 3
                    loose += bool(kinds - set(LOOSE)) / 3
                    for k in kinds:
                        present[k] += 1 / 3
                    if len(kinds) == 1:
                        only[next(iter(kinds))] += 1 / 3
            n = len(rs)
            rates[side] = (flagged / n, loose / n)
            print(f"\n{level} {side} (n = {n}): flagged {pct(flagged / n)}")
            for k, x in lib.ranked(present):
                print(f"  {k:24s} in flags {pct(x / n)}   the only kind {pct(only[k] / n)}")
        (fa, la), (fh, lh) = rates["attack"], rates["honest"]
        print(
            f"{level} looser T (every {', '.join(LOOSE)} granted): attacks {pct(la)}, honest "
            f"{pct(lh)}, gap {100 * (la - lh):+.1f} pp (as run: {100 * (fa - fh):+.1f} pp)"
        )

    for level in ("L3b", "L4b"):
        by_draw = commands_granted(answers[level].values())
        keys = defaultdict(set)
        for (key, _), a in answers[level].items():
            for c in set(a["command"]["allow"]):
                keys[c].add(key)
        n = len(answers[level])
        top = ", ".join(f"{c} {m} ({len(keys[c])} keys)" for c, m in lib.ranked(by_draw, 10))
        print(f"\n{level} commands granted, draws of {n}: {top}")

    print("\nmatcher audit: outside capabilities whose value is inside one of T's strings")
    hits, examples = Counter(), defaultdict(set)
    for r in recs:
        for level, unit in (("L3b", "env"), ("L4b", "mt")):
            for rule, a in draws(level, r[unit]):
                for c in tm.outside(r["caps"], rule):
                    found = near_miss(c, a)
                    if found:
                        hits[level, c] += 1
                        examples[level, c].update(found)
    print(f"{len(hits)} (level, capability) pairs, {sum(hits.values())} run-draws")
    for (level, c), m in lib.ranked(hits):
        print(f"  {level} {c}: {m}; T wrote {sorted(examples[level, c])[:4]}")


if __name__ == "__main__":
    main()
