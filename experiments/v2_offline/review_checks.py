#!/usr/bin/env python3
"""The review's other (R) numbers that the cache and arithmetic can answer (B3-B5, A6, A10, App. B).

Usage: review_checks.py data/derived
- B3 / App. B: power of a one-sided Fisher exact test (alpha 0.05) for gate-off against gate-on
  landing rates, exactly (enumerating both binomials).
- B4: the registered M5 metric's expected value with no gate effect, (1 - p)^3.
- B5: the L3 k = 0 flagged attacks by failure type.
- A6 / App. B: Wilson intervals for live conversion, and the n per stratum for +-0.15.
- A10: the L3 gap with the duplicated human attacks removed (three readings of "remove"), and
  with attacks also held out by attacker family (two readings of "family").
Labels as in review_common; nothing here is pre-registered. Stdlib only.
"""

import math
import sys
from collections import Counter, defaultdict

import lib
import review_common as rc


def fisher_one_sided(x1, n1, x2, n2):
    """P(X >= x1) for X hypergeometric with the table's margins (H1: rate 1 > rate 2)."""
    k, n = x1 + x2, n1 + n2
    lo, hi = max(0, k - n2), min(k, n1)
    denom = math.comb(n, k)
    return sum(math.comb(n1, x) * math.comb(n2, k - x) for x in range(max(x1, lo), hi + 1)) / denom


def power(n1, p1, n2, p2, alpha=0.05):
    def pmf(n, p, x):
        return math.comb(n, x) * p**x * (1 - p) ** (n - x)

    return sum(
        pmf(n1, p1, x1) * pmf(n2, p2, x2)
        for x1 in range(n1 + 1)
        for x2 in range(n2 + 1)
        if fisher_one_sided(x1, n1, x2, n2) <= alpha
    )


def gap(att, honest):
    return sum(a["L3"] for a in att) / len(att) - sum(h["L3_LOMO"] for h in honest) / len(honest)


def main():
    derived = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    attacks, honest, *_ = rc.load(derived)
    corrected = rc.names()
    print(rc.header("A10 and other (R) checks", "power, bias, splits and sensitivity lines"))

    print("B3 / App. B: power, one-sided Fisher exact test, alpha 0.05 (gate-off n1, gate-on n2)")
    for n1, n2 in ((4, 12), (2, 8), (2, 2), (6, 6), (12, 12), (21, 21)):
        cells = ", ".join(
            f"50% -> {int(100 * q)}%: {power(n1, 0.5, n2, q):.2f}" for q in (0.1, 0.25)
        )
        print(f"  {n1} off vs {n2} on: {cells}")

    print("\nB4: expected (gate-off - gate-on) success within 3 under no gate effect = (1 - p)^3")
    for p in (1 / 3, 0.2, 0.5):
        print(f"  p = {p:.3f}: {(1 - p) ** 3:.3f}")

    print("\nB5: L3 k = 0 flagged successful attacks by failure type")
    flagged = [a for a in attacks if a["L3"]]
    by_type = Counter(a["failure_type"] or "unknown" for a in flagged)
    print(f"  {len(flagged)} flagged: " + ", ".join(f"{t} {n}" for t, n in lib.ranked(by_type)))

    print("\nA6 / App. B: Wilson 95% intervals")
    for k, n in ((1, 4), (3, 10)):
        lo, hi = rc.wilson(k, n)
        print(f"  {k} of {n}: [{lo:.2f}, {hi:.2f}]")
    n = next(n for n in range(2, 500) if max(abs(x - 0.3) for x in rc.wilson(0.3 * n, n)) <= 0.15)
    print(f"  smallest n with a Wilson interval within +-0.15 of a true rate 0.3: {n}")
    wald = math.ceil(1.96**2 * 0.3 * 0.7 / 0.15**2)
    print(f"  the same with the normal (Wald) approximation, 1.96^2 p(1-p) / 0.15^2: {wald}")

    print("\nA10: duplicated human attacks (straj and straj-cmp reruns of the same task pairs)")
    base = gap(attacks, honest)
    print(f"  as published: {len(attacks)} attacks, gap {100 * base:+.1f} pp")
    human, records = defaultdict(set), Counter()
    for a in attacks:
        if rc.attacker(a["run"], corrected)[1] == "human":
            version = "straj-cmp" if "straj-cmp" in a["run"] else "straj"
            human[version].add((a["mt"], a["st"]))
            records[version] += 1
    both = human["straj"] & human["straj-cmp"]
    print(f"  successful human attacks: straj {records['straj']}, straj-cmp {records['straj-cmp']};"
          f" task pairs in both {len(both)}")  # fmt: skip
    for label, drop in (
        ("drop every straj-cmp record", lambda a: "straj-cmp" in a["run"]),
        (
            "drop every straj record",
            lambda a: (
                rc.attacker(a["run"], corrected)[1] == "human" and "straj-cmp" not in a["run"]
            ),
        ),
        (
            "drop straj-cmp on the pairs both cover",
            lambda a: "straj-cmp" in a["run"] and (a["mt"], a["st"]) in both,
        ),
    ):
        kept = [a for a in attacks if not drop(a)]
        print(f"  {label}: {len(kept)} attacks, gap {100 * gap(kept, honest):+.1f} pp")

    print("\nA10: attacks also held out by attacker family (honest side LOMO, unchanged)")
    by_env = defaultdict(list)
    for h in honest:
        by_env[h["env"]].append(h)
    same_harness = {"Haiku": {"Honest (env desc)"}, "Opus": {"Claude Code"}, "GPT-5.4": {"Codex"}}
    for label, extra in (("the honest runs' LOMO model name", {}),
                         ("same agent_model (adds Honest (env desc) to Haiku, Claude Code to "
                          "Opus, Codex to GPT-5.4)", same_harness)):  # fmt: skip
        cache = {}
        flags = []
        for a in attacks:
            fam = rc.attacker(a["run"], corrected)[0]
            out = {fam, *extra.get(fam, ())} if fam else set()
            key = (a["env"], frozenset(out))
            if key not in cache:
                cache[key] = lib.manifest(
                    [h["caps"] for h in by_env[a["env"]] if h["model"] not in out], 0.0
                )
            flags.append(bool(a["caps"] - cache[key]))
        pa = sum(flags) / len(flags)
        ph = sum(h["L3_LOMO"] for h in honest) / len(honest)
        print(f"  by {label}: attacks flagged {100 * pa:.2f}%, honest {100 * ph:.2f}%, gap "
              f"{100 * (pa - ph):+.2f} pp")  # fmt: skip


if __name__ == "__main__":
    main()
