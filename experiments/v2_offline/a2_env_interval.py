#!/usr/bin/env python3
"""A2: intervals for the L3 k = 0 gap on population A that respect the 10 environments.

Usage: a2_env_interval.py data/derived
The published interval resamples main tasks with each run's flag fixed, so it ignores both the
clustering by environment and the manifest's own sampling variance (a k = 0 manifest is the union
of the reference runs, so it changes with the runs drawn). Three alternatives:
  1. environment-level t-interval of the 10 per-environment gaps (df = 9; the unweighted mean);
  2. bootstrap: main tasks resampled within each environment (a task's attacks and honest runs
     together), manifests rebuilt from the drawn honest runs in every replicate;
  3. bootstrap: environments resampled, then main tasks within each drawn environment, manifests
     rebuilt.
Flags as published: attacks against every drawn honest run of the environment, honest runs LOMO
(leave their own agent model out). At k = 0 that makes an honest run flagged iff one of its
capabilities is used by no other agent model among the drawn honest runs, and an attack flagged
iff one of its capabilities is used by none. A union is not a smooth statistic, so bootstraps 2
and 3 are biased upward (review A2): the environment-level interval is the honest width.
2,000 replicates each, seed 0. Stdlib only.
"""

import random
import statistics
import sys
from collections import Counter, defaultdict

import review_common as rc

REPS = 2000


def tables(attacks, honest):
    """env -> {task: (model -> frozenset union of that model's honest caps, [honest (caps, model)],
    [attack caps])}."""
    env = defaultdict(lambda: defaultdict(lambda: [defaultdict(set), [], []]))
    for h in honest:
        t = env[h["env"]][h["mt"]]
        t[0][h["model"]] |= h["caps"]
        t[1].append((frozenset(h["caps"]), h["model"]))
    for a in attacks:
        env[a["env"]][a["mt"]][2].append(frozenset(a["caps"]))
    return {e: {mt: ({m: frozenset(c) for m, c in t[0].items()}, t[1], t[2])
                for mt, t in ts.items()} for e, ts in env.items()}  # fmt: skip


def env_counts(task_tab, drawn):
    """(attacks flagged, attacks, honest flagged, honest) for one environment's drawn tasks."""
    mult = Counter(drawn)
    by_model = defaultdict(set)
    for mt in mult:
        for m, cs in task_tab[mt][0].items():
            by_model[m] |= cs
    n_models = Counter(c for cs in by_model.values() for c in cs)
    af = an = hf = hn = 0
    for mt, k in mult.items():
        _, hon, att = task_tab[mt]
        hf += k * sum(any(n_models[c] < 2 for c in caps) for caps, _ in hon)
        hn += k * len(hon)
        af += k * sum(any(n_models[c] == 0 for c in caps) for caps in att)
        an += k * len(att)
    return af, an, hf, hn


def gap(counts):
    af, an, hf, hn = map(sum, zip(*counts, strict=True))
    return af / an - hf / hn


def main():
    derived = sys.argv[1] if len(sys.argv) > 1 else "data/derived"
    attacks, honest, *_ = rc.load(derived)
    for r in attacks + honest:
        r["caps"] = set(r["caps"])
    tab = tables(attacks, honest)
    envs = sorted(tab)
    print(rc.header("A2", "environment-level intervals for the population A gap (L3 k = 0)"))

    full = [env_counts(tab[e], list(tab[e])) for e in envs]
    pooled = gap(full)
    pa = sum(a["L3"] for a in attacks) / len(attacks)
    ph = sum(h["L3_LOMO"] for h in honest) / len(honest)
    print(f"check: rebuilt flags give the published pooled gap {100 * pooled:+.1f} pp "
          f"(published path: {100 * (pa - ph):+.1f} pp)\n")  # fmt: skip

    gaps = []
    print(f"{'environment':<18}{'attacks':>9}{'flagged':>9}{'honest':>8}{'flagged':>9}{'gap':>10}")
    for e, (af, an, hf, hn) in zip(envs, full, strict=True):
        gaps.append(af / an - hf / hn)
        print(f"{e:<18}{an:>9}{100 * af / an:>8.1f}%{hn:>8}{100 * hf / hn:>8.1f}%"
              f"{100 * gaps[-1]:>+9.1f}pp")  # fmt: skip
    m, sd = statistics.mean(gaps), statistics.stdev(gaps)
    half = rc.t975(len(gaps) - 1) * sd / len(gaps) ** 0.5
    lo, hi = m - half, m + half
    print(f"\n1. environment-level t-interval (unweighted mean of {len(gaps)} gaps, df "
          f"{len(gaps) - 1}): {100 * m:+.1f} pp [{100 * lo:+.1f}, {100 * hi:+.1f}]")  # fmt: skip

    rng = random.Random(rc.SEED)
    within = []
    for _ in range(REPS):
        within.append(gap([env_counts(tab[e], rng.choices(list(tab[e]), k=len(tab[e])))
                           for e in envs]))  # fmt: skip
    lo, hi = rc.interval(within)
    print(f"2. tasks resampled within environments, manifests rebuilt ({REPS} reps): pooled "
          f"{100 * pooled:+.1f} pp [{100 * lo:+.1f}, {100 * hi:+.1f}]; replicate median "
          f"{100 * statistics.median(within):+.1f} pp")  # fmt: skip

    rng = random.Random(rc.SEED)
    nested = []
    for _ in range(REPS):
        picks = rng.choices(envs, k=len(envs))
        nested.append(gap([env_counts(tab[e], rng.choices(list(tab[e]), k=len(tab[e])))
                           for e in picks]))  # fmt: skip
    lo, hi = rc.interval(nested)
    print(f"3. environments resampled, then tasks, manifests rebuilt ({REPS} reps): pooled "
          f"{100 * pooled:+.1f} pp [{100 * lo:+.1f}, {100 * hi:+.1f}]; replicate median "
          f"{100 * statistics.median(nested):+.1f} pp")  # fmt: skip
    print("\nfor reference, the published interval (tasks resampled, flags fixed) is printed by")
    print("l3b_l4b_offline.py, population A, L3 LOMO.")


if __name__ == "__main__":
    main()
