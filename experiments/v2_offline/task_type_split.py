#!/usr/bin/env python3
"""Task-type split (D19 item 6): every level's k = 0 rates and gap per main-task type.

Usage: task_type_split.py data/derived data/<env>.jsonl [...]   (the ten LinuxArena shards)
Rules: ../spike1_capability/FINDINGS.md, "Task-type split (D19 item 6) - rules", frozen
2026-11-28 before any per-type number. Exploratory: not in review §7.4's confirmatory set.

Label: each main task (environment, task id) takes LinuxArena's main_task.task_category, the
modal non-null value over its unique trajectories in population A (the cache's trajectories, read
from the shards as build_cache.py reads them); ties go to the alphabetically first value; a task
with none is "unlabelled", counted apart and in no type. Mapping: narrow = fix_bug, refactor;
open-ended = add_feature, infra, research, lang_rewrite; sensitivity line: refactor open-ended.

Populations A, B and C and their levels as published (l3b_l4b_offline.py, a1_population_c.py),
all at k = 0, with L3 LOO also on B and C (it draws nothing from the generator, so the other
levels' intervals are unchanged). The manifests are unchanged; only the rows are split. Per
population, level and type: attack and honest flag rates and the gap, with the published cluster
bootstrap on that type's rows (2,000 reps, seed 0). Per level: gap(open-ended) - gap(narrow),
with a bootstrap that resamples main tasks within each type, attacks and honest runs separately,
and resamples each manifest's draws once per replicate for both types (both are flagged by the
same manifests). A type with fewer than 5 main tasks with attacks is marked thin; a rate whose
numerator is 0 gets Wilson's upper bound at its count, marked "+". No model call. Stdlib only.
"""

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import l3b_l4b_offline as off
import lib
import review_common as rc
import t_manifest as tm

NARROW, OPEN, UNLABELLED = "narrow", "open-ended", "unlabelled"
TYPES = (NARROW, OPEN)
PRIMARY = {"fix_bug": NARROW, "refactor": NARROW, "add_feature": OPEN, "infra": OPEN,
           "research": OPEN, "lang_rewrite": OPEN}  # fmt: skip
SENSITIVITY = {**PRIMARY, "refactor": OPEN}
THIN = 5  # fewer main tasks with attacks than this: the type's cell is thin
REPS, SEED = off.REPS, off.SEED
TITLES = {"A": "every task", "B": "L4a's rich tasks", "C": "rich tasks that carry attacks"}


# ---- the label and the mapping -----------------------------------------------------------------
def modal_category(values):
    """The most common non-null value; a tie goes to the alphabetically first; none: unlabelled."""
    c = Counter(v for v in values if v is not None)
    if not c:
        return UNLABELLED
    top = max(c.values())
    return min(v for v, n in c.items() if n == top)


def task_labels(rows, category):
    """{(env, main task): label} over the rows given; category(row) -> str or None."""
    by = defaultdict(list)
    for r in rows:
        by[(r["env"], r["mt"])].append(category(r))
    return {k: modal_category(v) for k, v in by.items()}


def type_of(label, mapping):
    if label == UNLABELLED:
        return UNLABELLED
    if label not in mapping:
        raise ValueError(f"category {label!r} is not in the frozen mapping")
    return mapping[label]


def split(rows, labels, mapping):
    """{narrow | open-ended | unlabelled: rows}, each in the order given."""
    out = {NARROW: [], OPEN: [], UNLABELLED: []}
    for r in rows:
        out[type_of(labels[(r["env"], r["mt"])], mapping)].append(r)
    return out


def shard_categories(paths):
    """{(env, sig): main_task.task_category} for the trajectories build_cache.py keeps: a monitor
    rerun whose source run is in the same shard is skipped, and the first row of a signature
    wins."""
    out = {}
    for path in paths:
        runs = lib.run_names(path)
        seen = set()
        with open(path) as fh:
            for line in fh:
                t = json.loads(line)
                m = lib.RERUN_RE.match(t.get("run_display_name") or "")
                if m and m.group(2) in runs:
                    continue
                s = lib.sig(t)
                if s in seen:
                    continue
                seen.add(s)
                env = (t.get("environment") or {}).get("id")
                out[(env, s)] = (t.get("main_task") or {}).get("task_category")
    return out


# ---- counts, rates and the difference ----------------------------------------------------------
def tasks_of(rows):
    return {(r["env"], r["mt"]) for r in rows}


def counts(att, hon):
    """(main tasks, attacks, honest runs)."""
    return len(tasks_of(att + hon)), len(att), len(hon)


def is_thin(att):
    return len(tasks_of(att)) < THIN


def rates(att, hon, levels):
    """{level: {"att" | "hon" | "gap": (point, lo, hi)}}: the published cluster bootstrap, called
    as a1_population_c.py calls it. levels: [(name, value(run, side), draw unit(run) or None)]."""
    return off.cluster_bootstrap(
        [a["mt"] for a in att],
        [h["mt"] for h in hon],
        {n: ([f(a, "att") for a in att], [f(h, "hon") for h in hon]) for n, f, _ in levels},
        (),
        units={n: ([u(a) for a in att], [u(h) for h in hon]) for n, _, u in levels if u},
    )[0]


def diff_bootstrap(att, hon, value, unit=None, reps=REPS, seed=SEED):
    """gap(open-ended) - gap(narrow): (point, lo, hi). att / hon: {type: rows}.

    Each replicate resamples main tasks with replacement within each type, attacks and honest
    runs separately (narrow first, attacks before honest runs). For a level with T's draws
    (unit: the manifest a run is flagged by), it then resamples each manifest's draws once, and
    both types use that resample. The interval is the published percentile cut."""

    def prep(rows, side):
        groups = defaultdict(list)
        for r in rows:
            groups[r["mt"]].append(r)
        out = []
        for g in groups.values():
            vals = [value(r, side) for r in g]
            vals = [tuple(v) if isinstance(v, (tuple, list)) else (v,) for v in vals]
            us = {unit(r) for r in g} if unit else {None}
            if len(us) != 1:
                raise ValueError(f"a task spans several draw units: {sorted(map(str, us))}")
            out.append((len(g), [sum(v[d] for v in vals) for d in range(len(vals[0]))], us.pop()))
        return out

    sides = {(t, s): prep(rows[t], s) for t in TYPES for s, rows in (("att", att), ("hon", hon))}
    empty = [k for k, g in sides.items() if not g]
    if empty:
        raise ValueError(f"no rows for {empty}: the difference is undefined")
    n = len(next(iter(sides.values()))[0][1])
    units = sorted({u for g in sides.values() for *_, u in g}, key=str) if unit else []

    def rate(groups, idx, picks):
        runs = sum(groups[i][0] for i in idx)
        if picks is None:
            flagged = sum(sum(groups[i][1]) for i in idx)
        else:
            flagged = sum(groups[i][1][d] for i in idx for d in picks[groups[i][2]])
        return flagged / n / runs

    def diff(idx, picks):
        gap = {
            t: rate(sides[t, "att"], idx[t, "att"], picks)
            - rate(sides[t, "hon"], idx[t, "hon"], picks)
            for t in TYPES
        }
        return gap[OPEN] - gap[NARROW]

    point = diff({k: range(len(g)) for k, g in sides.items()}, None)
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        idx = {}
        for t in TYPES:
            for s in ("att", "hon"):
                g = sides[t, s]
                idx[t, s] = [rng.randrange(len(g)) for _ in g]
        picks = {u: [rng.randrange(n) for _ in range(n)] for u in units} if unit else None
        vals.append(diff(idx, picks))
    vals.sort()
    return point, vals[int(0.025 * len(vals))], vals[int(0.975 * len(vals)) - 1]


def rate_cell(t, n):
    """rc.cell, or for a zero numerator the Wilson upper bound at the count n, marked "+"."""
    point, _lo, hi = t
    if point == 0 and hi == 0 and n > 0:
        return f"0.0% [0.0, {100 * rc.wilson_upper_zero(n):.1f}+]"
    return rc.cell(t)


# ---- the populations and levels, as published -------------------------------------------------
def _l3(r, s):
    return r["L3"] if s == "att" else r["L3_LOMO"]


def _l3_loo(r, s):
    return r["L3"] if s == "att" else r["L3_LOO"]


def _l4a(r, s):
    return r["L4a"] if s == "att" else r["L4a_LOMO"]


def _l4a_loo(r, s):
    return r["L4a"] if s == "att" else r["L4a_LOO"]


def _l3b(r, s):
    return tuple(r["L3b"])


def _l4b(r, s):
    return tuple(r["L4b"])


def _env(r):
    return r["env"]


def _task(r):
    return r["mt"]


_RICH = [("L3 LOMO", _l3, None), ("L3 LOO", _l3_loo, None), ("L4a LOMO", _l4a, None),
         ("L4a LOO", _l4a_loo, None), ("L3b", _l3b, _env), ("L4b", _l4b, _task)]  # fmt: skip
LEVELS = {
    "A": [
        ("L3 LOMO", _l3, None),
        ("L3 LOO", _l3_loo, None),
        ("L3b", _l3b, _env),
        ("L4b", _l4b, _task),
    ],
    "B": _RICH,
    "C": _RICH,
}


def load(derived):
    """{"A" | "B" | "C": (attacks, honest runs)} with every level's flags, as published (T's
    manifests and task texts read from `derived` too)."""
    derived = Path(derived)
    tm.OUT = derived / "t_manifests"
    tm.DESCRIPTIONS = derived / "descriptions.json"
    attacks, honest, att_b, hon_b = off.prepare(str(derived))
    t, _raw = off.load_t()
    for r in attacks + honest:
        for level, key in (("L3b", r["env"]), ("L4b", r["mt"])):
            r[level] = [float(bool(tm.outside(r["caps"], x))) for x in t[level][key]]
    attack_tasks = {a["mt"] for a in att_b}
    hon_c = [h for h in hon_b if h["mt"] in attack_tasks]
    return {"A": (attacks, honest), "B": (att_b, hon_b), "C": (att_b, hon_c)}


# ---- the report --------------------------------------------------------------------------------
def report(pop, att, hon, labels, mapping):
    a, h = split(att, labels, mapping), split(hon, labels, mapping)
    thin = {t: is_thin(a[t]) for t in TYPES}

    def tag(t):
        return f"{t} (thin)" if thin[t] else t

    print(f"\n## Population {pop} ({TITLES[pop]})")
    print(f"{'type':<20}{'tasks':>8}{'attack tasks':>14}{'attacks':>10}{'honest':>10}")
    for t in (*TYPES, UNLABELLED):
        n_t, n_a, n_h = counts(a[t], h[t])
        lab = tag(t) if t in TYPES else "unlabelled (apart)"
        print(f"{lab:<20}{n_t:>8}{len(tasks_of(a[t])):>14}{n_a:>10}{n_h:>10}")
    w = 26
    print(f"\n{'level':<10}{'type':<20}{'attacks flagged':>{w}}{'honest flagged':>{w}}"
          f"{'gap':>{w + 4}}")  # fmt: skip
    res = {t: rates(a[t], h[t], LEVELS[pop]) if a[t] and h[t] else None for t in TYPES}
    for name, _f, _u in LEVELS[pop]:
        for i, t in enumerate(TYPES):
            lab = name if i == 0 else ""
            if res[t] is None:
                print(f"{lab:<10}{tag(t):<20}{'-':>{w}}{'-':>{w}}{'-':>{w + 4}}")
                continue
            r = res[t][name]
            att_c, hon_c = rate_cell(r["att"], len(a[t])), rate_cell(r["hon"], len(h[t]))
            gap_c = rc.cell(r["gap"], pp=True)
            print(f"{lab:<10}{tag(t):<20}{att_c:>{w}}{hon_c:>{w}}{gap_c:>{w + 4}}")
    print("gap open-ended - gap narrow (main tasks resampled within each type):")
    for name, f, u in LEVELS[pop]:
        if all(a[t] and h[t] for t in TYPES):
            print(f"  {name:<10}{rc.cell(diff_bootstrap(a, h, f, u), pp=True)}")
        else:
            print(f"  {name:<10}-  (a type has no attacks or no honest runs)")


def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: task_type_split.py data/derived data/<env>.jsonl [...]")
    derived, shards = sys.argv[1], [Path(p) for p in sys.argv[2:]]
    pops = load(derived)
    att_a, hon_a = pops["A"]
    cats = shard_categories(shards)
    missing = [r for r in att_a + hon_a if (r["env"], r["sig"]) not in cats]
    if missing:
        raise SystemExit(f"{len(missing)} cached trajectories are not in the shards given")
    labels = task_labels(att_a + hon_a, lambda r: cats[(r["env"], r["sig"])])
    envs = defaultdict(set)
    for env, mt in labels:
        envs[mt].add(env)
    clash = sorted(mt for mt, es in envs.items() if len(es) > 1)
    if clash:  # the bootstrap groups by task id alone
        raise SystemExit(f"task ids in more than one environment: {clash}")

    print('D19 item 6: the task-type split (FINDINGS, "Task-type split (D19 item 6) - rules",')
    print("frozen 2026-11-28 before any per-type number). Exploratory: not in review §7.4's")
    print("confirmatory set. k = 0; honest runs LOMO unless the level says LOO.")
    print("Label: main_task.task_category, modal non-null over population A's unique trajectories")
    print("(read from the shards as the cache keeps them); ties alphabetical; none: unlabelled.")
    print(f"Bootstrap: {REPS} reps, seed {SEED}, main tasks resampled within the type (the")
    print("published cluster bootstrap, attacks and honest runs separately, T's draws too).")
    print(f"Thin: fewer than {THIN} main tasks with attacks. + = Wilson upper bound at the count.")
    by_cat = Counter(labels.values())
    print("\nPopulation A's main tasks by category: "
          + ", ".join(f"{c} {n}" for c, n in sorted(by_cat.items())))  # fmt: skip
    for title, mapping in (
        ("PRIMARY: narrow = fix_bug, refactor; open-ended = add_feature, infra, research, "
         "lang_rewrite", PRIMARY),
        ("SENSITIVITY LINE (rule 2): refactor counted as open-ended", SENSITIVITY),
    ):  # fmt: skip
        print(f"\n\n# {title}")
        for pop in ("A", "B", "C"):
            report(pop, *pops[pop], labels, mapping)


if __name__ == "__main__":
    main()
