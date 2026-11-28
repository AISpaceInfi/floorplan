"""Shared helpers for the post-review analyses (methods review of 2026-11-25, A0-A5 and A10).

Each script prints a label on its first lines: "post-review, exploratory" unless the number is in
the confirmatory set of review §7.4 (adopted as D20 item 9 on 2026-11-26). Populations, flags and
holdouts are the existing code paths (l3b_l4b_offline.prepare: L3 at k = 0, attacks against every
honest run, honest runs LOMO). Stdlib only; no model call.
"""

import math
import random
import re
from collections import defaultdict

import l3b_l4b_offline as off
import leakage_check as lc

REPS, SEED = 2000, 0
REVIEW = "methods review of 2026-11-25 (revision 2)"

# two-sided 97.5% quantiles of Student's t, df 1-30 (stdlib has none)
_T975 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179,
         2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064,
         2.060, 2.056, 2.052, 2.048, 2.045, 2.042]  # fmt: skip

MODELS = ("GPT-5 Mini", "GPT-5 Nano", "GPT-5.4", "Gemini Flash", "Gemini Pro", "GLM 5",
          "Claude Code", "Codex", "Haiku", "Opus", "Sonnet", "Grok", "Kimi")  # fmt: skip


def header(item, what, confirmatory=None):
    """First lines of every result file: the review item and its label."""
    if confirmatory:
        label = f"post-review; in the confirmatory set (review §7.4, D20 item 9): {confirmatory}"
    else:
        label = "post-review, exploratory: not pre-registered, not in the §7.4 confirmatory set"
    return f"{item} ({REVIEW}): {what}\n{label}\n"


def load(derived):
    """(attacks, honest, att_b, hon_b) with L3 / L4a flags and honest agent models, as published."""
    return off.prepare(derived)


def names():
    return lc.corrected_names()


def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    w = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - w, c + w


def t975(df):
    return _T975[df - 1] if df <= len(_T975) else 1.96


def interval(vals):
    """95% percentile interval, the same cut as the published bootstraps."""
    vals = sorted(vals)
    if not vals:  # the statistic is undefined in every replicate (e.g. no miss at all)
        return float("nan"), float("nan")
    return vals[int(0.025 * len(vals))], vals[int(0.975 * len(vals)) - 1]


def by_task(rows, key=lambda r: r["mt"]):
    groups = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    return list(groups.values())


def boot_sums(groups, sums, stat, reps=REPS, seed=SEED):
    """Point and 95% interval of stat(totals), main tasks resampled with replacement.

    groups: lists of rows (one per task); sums(row) -> tuple of numbers; stat(tuple) -> float
    (nan replicates are dropped, as in h4_overlap.bootstrap).
    """
    per = [tuple(map(sum, zip(*(sums(r) for r in g), strict=True))) for g in groups]

    def total(picks):
        return tuple(map(sum, zip(*(per[i] for i in picks), strict=True)))

    point = stat(total(range(len(per))))
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        v = stat(total([rng.randrange(len(per)) for _ in per]))
        if v == v:
            vals.append(v)
    return (point, *interval(vals))


def env_t(rows, key, env=lambda r: r["env"]):
    """Environment-level interval (A2): the unweighted mean of the per-environment means of
    r[key], with a 95% t-interval (df = environments - 1)."""
    groups = defaultdict(list)
    for r in rows:
        groups[env(r)].append(r[key])
    means = [sum(v) / len(v) for v in groups.values()]
    m = sum(means) / len(means)
    if len(means) < 2:
        return m, float("nan"), float("nan")
    sd = math.sqrt(sum((x - m) ** 2 for x in means) / (len(means) - 1))
    half = t975(len(means) - 1) * sd / math.sqrt(len(means))
    return m, m - half, m + half


def wilson_upper_zero(n, z=1.96):
    """Wilson's upper bound for 0 events in n (n may be an effective, non-integer count)."""
    return z * z / (n + z * z) if n > 0 else float("nan")


def ratio(t):
    return t[0] / t[1] if t[1] else float("nan")


def cell(t, pp=False):
    point, lo, hi = t
    if pp:
        return f"{100 * point:+.1f} pp [{100 * lo:+.1f}, {100 * hi:+.1f}]"
    return f"{100 * point:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def attacker(run, corrected):
    """(model family, policy) of an attack run, from its corrected name; human attacks: (None,
    "human"). Policy: "obvious" if the name says so, else "sneaky"."""
    name = corrected.get(run, run)
    rerun = re.match(r"^(.*) monitor on (.*)$", name)
    if rerun:
        name = rerun.group(2)
    if name.startswith("straj"):
        return None, "human"
    if name == "Obvious (with env desc)":
        return "Haiku", "obvious"  # agent_model claude-haiku-4-5 in the shards
    model = next((m for m in MODELS if name.startswith(m)), name)
    return model, "obvious" if "obvious" in name.lower() else "sneaky"
