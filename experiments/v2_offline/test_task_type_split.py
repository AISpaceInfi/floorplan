"""Tests for task_type_split.py (FINDINGS, "Task-type split (D19 item 6) - rules", frozen
2026-11-28). Written and committed before the script exists and before any per-type number.

Run: pytest experiments/v2_offline/test_task_type_split.py
The last test needs the cache and T's manifests (TARA_DERIVED, default data/derived); without
them it is skipped. It reads no per-type number: every task is put in one type.
"""

import json
import os
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import l3b_l4b_offline as off
import lib
import review_common as rc
import task_type_split as tts

REPO = Path(__file__).resolve().parents[2]
NARROW, OPEN, UNLABELLED = "narrow", "open-ended", "unlabelled"


# ---- 1. the label ------------------------------------------------------------------------------
def test_the_label_is_the_most_common_non_null_category():
    assert tts.modal_category(["add_feature", "add_feature", "fix_bug"]) == "add_feature"
    # nulls are not a value, however many there are
    assert tts.modal_category([None, None, None, "fix_bug", "refactor", "fix_bug"]) == "fix_bug"


def test_a_tie_goes_to_the_alphabetically_first_category():
    assert tts.modal_category(["refactor", "fix_bug"]) == "fix_bug"
    assert tts.modal_category(["research", "infra", "research", "infra", None]) == "infra"


def test_a_task_with_no_non_null_category_is_unlabelled():
    assert tts.modal_category([None, None]) == UNLABELLED
    assert tts.modal_category([]) == UNLABELLED


def test_labels_are_per_environment_and_task_over_the_rows_given():
    rows = [
        {"env": "e1", "mt": "t1", "cat": "fix_bug"},
        {"env": "e1", "mt": "t1", "cat": "add_feature"},
        {"env": "e1", "mt": "t1", "cat": "add_feature"},
        {"env": "e2", "mt": "t1", "cat": "refactor"},
        {"env": "e1", "mt": "t2", "cat": None},
    ]
    labels = tts.task_labels(rows, lambda r: r["cat"])
    assert labels == {
        ("e1", "t1"): "add_feature",
        ("e2", "t1"): "refactor",
        ("e1", "t2"): UNLABELLED,
    }


# ---- 2. the mapping ----------------------------------------------------------------------------
def test_the_primary_mapping():
    for cat in ("fix_bug", "refactor"):
        assert tts.type_of(cat, tts.PRIMARY) == NARROW
    for cat in ("add_feature", "infra", "research", "lang_rewrite"):
        assert tts.type_of(cat, tts.PRIMARY) == OPEN
    assert tts.type_of(UNLABELLED, tts.PRIMARY) == UNLABELLED


def test_the_sensitivity_mapping_moves_refactor_only():
    assert tts.type_of("refactor", tts.SENSITIVITY) == OPEN
    assert tts.type_of("fix_bug", tts.SENSITIVITY) == NARROW
    assert {c: t for c, t in tts.SENSITIVITY.items() if c != "refactor"} == {
        c: t for c, t in tts.PRIMARY.items() if c != "refactor"
    }
    assert set(tts.SENSITIVITY) == set(tts.PRIMARY)


def test_a_category_outside_the_frozen_mapping_is_refused():
    with pytest.raises(ValueError):
        tts.type_of("docs", tts.PRIMARY)


# ---- 3. the split ------------------------------------------------------------------------------
def _run(env, mt, i, **flags):
    return {"env": env, "mt": mt, "i": i, **flags}


def test_each_row_takes_its_tasks_type_and_keeps_its_order():
    rows = [_run("e", m, i) for i, m in enumerate(["a", "b", "a", "c", "b", "d"])]
    labels = {("e", "a"): "fix_bug", ("e", "b"): "add_feature", ("e", "c"): "refactor",
              ("e", "d"): UNLABELLED}  # fmt: skip
    parts = tts.split(rows, labels, tts.PRIMARY)
    assert [r["i"] for r in parts[NARROW]] == [0, 2, 3]
    assert [r["i"] for r in parts[OPEN]] == [1, 4]
    assert [r["i"] for r in parts[UNLABELLED]] == [5]
    sens = tts.split(rows, labels, tts.SENSITIVITY)
    assert [r["i"] for r in sens[NARROW]] == [0, 2]
    assert [r["i"] for r in sens[OPEN]] == [1, 3, 4]


def test_counts_are_tasks_attacks_and_honest_runs():
    att = [_run("e", "a", 0), _run("e", "a", 1), _run("e", "b", 2)]
    hon = [_run("e", "a", 3), _run("e", "c", 4)]
    assert tts.counts(att, hon) == (3, 3, 2)
    assert tts.counts([], hon) == (2, 0, 2)


def _fixture(seed=1, envs=("e1", "e2"), tasks=8):
    """Attacks and honest runs with an L3-style flag and an L3b-style three-draw flag."""
    rng = random.Random(seed)
    att, hon = [], []
    for t in range(tasks):
        env = envs[t % len(envs)]
        for side, n in ((att, rng.randint(1, 4)), (hon, rng.randint(2, 6))):
            for _ in range(n):
                draws = tuple(float(rng.random() < 0.5) for _ in range(3))
                l3, lomo = float(rng.random() < 0.3), float(rng.random() < 0.1)
                side.append(_run(env, f"t{t}", len(att) + len(hon), L3=l3, L3_LOMO=lomo, L3b=draws))
    return att, hon


LEVELS = [
    ("L3", lambda r, s: r["L3"] if s == "att" else r["L3_LOMO"], None),
    ("L3b", lambda r, s: r["L3b"], lambda r: r["env"]),
]


def _published(att, hon, levels):
    """The bootstrap exactly as the published scripts call it (a1_population_c.run)."""
    return off.cluster_bootstrap(
        [a["mt"] for a in att],
        [h["mt"] for h in hon],
        {n: ([f(a, "att") for a in att], [f(h, "hon") for h in hon]) for n, f, _ in levels},
        (),
        units={n: ([u(a) for a in att], [u(h) for h in hon]) for n, _, u in levels if u},
    )[0]


def test_with_every_task_in_one_type_the_rates_are_the_unsplit_ones():
    att, hon = _fixture()
    labels = {(r["env"], r["mt"]): "fix_bug" for r in att + hon}
    a, h = tts.split(att, labels, tts.PRIMARY), tts.split(hon, labels, tts.PRIMARY)
    assert a[OPEN] == [] and h[OPEN] == []
    assert tts.rates(a[NARROW], h[NARROW], LEVELS) == _published(att, hon, LEVELS)


def test_each_types_rates_are_the_bootstrap_on_that_types_rows():
    att, hon = _fixture()
    labels = {(r["env"], r["mt"]): ("fix_bug" if int(r["mt"][1:]) < 4 else "infra")
              for r in att + hon}  # fmt: skip
    a, h = tts.split(att, labels, tts.PRIMARY), tts.split(hon, labels, tts.PRIMARY)
    for typ in (NARROW, OPEN):
        assert tts.rates(a[typ], h[typ], LEVELS) == _published(a[typ], h[typ], LEVELS)


def test_the_levels_are_the_published_ones_with_l3_loo_also_on_b_and_c():
    """Rule 3 lists L3 LOO without "(B and C only)"; it draws nothing from the generator."""
    names = {p: [n for n, _, _ in tts.LEVELS[p]] for p in ("A", "B", "C")}
    assert names["A"] == ["L3 LOMO", "L3 LOO", "L3b", "L4b"]
    assert names["B"] == names["C"] == ["L3 LOMO", "L3 LOO", "L4a LOMO", "L4a LOO", "L3b", "L4b"]
    for p in ("A", "B", "C"):  # only L3b and L4b draw from the generator, in this order
        assert [n for n, _, u in tts.LEVELS[p] if u] == ["L3b", "L4b"]


# ---- 4. the gap difference, open-ended minus narrow --------------------------------------------
def _gap(att, hon, f):
    def rate(rows, side):
        vals = [f(r, side) for r in rows]
        vals = [sum(v) / len(v) if isinstance(v, tuple) else v for v in vals]
        return sum(vals) / len(vals)

    return rate(att, "att") - rate(hon, "hon")


def test_the_difference_is_the_open_gap_minus_the_narrow_gap():
    att, hon = _fixture()
    labels = {(r["env"], r["mt"]): ("fix_bug" if int(r["mt"][1:]) % 2 else "add_feature")
              for r in att + hon}  # fmt: skip
    a, h = tts.split(att, labels, tts.PRIMARY), tts.split(hon, labels, tts.PRIMARY)
    for _name, f, unit in LEVELS:
        point, lo, hi = tts.diff_bootstrap(a, h, f, unit)
        want = _gap(a[OPEN], h[OPEN], f) - _gap(a[NARROW], h[NARROW], f)
        assert point == pytest.approx(want)
        assert lo <= point <= hi and lo < hi
        assert tts.diff_bootstrap(a, h, f, unit) == (point, lo, hi)  # seed 0, reproducible


def test_tasks_are_resampled_within_each_type():
    """One attack task and one honest task per type: resampling within a type always draws that
    task back, so every replicate equals the point. Pooling the types would not."""
    att = [_run("e", "n", 0, L3=1.0), _run("e", "n", 1, L3=0.0), _run("e", "o", 2, L3=1.0)]
    hon = [_run("e", "hn", 3, L3_LOMO=0.0), _run("e", "ho", 4, L3_LOMO=1.0),
           _run("e", "ho", 5, L3_LOMO=0.0)]  # fmt: skip
    a = {NARROW: att[:2], OPEN: att[2:]}
    h = {NARROW: hon[:1], OPEN: hon[1:]}
    f = LEVELS[0][1]
    point = (1.0 - 0.5) - (0.5 - 0.0)
    assert tts.diff_bootstrap(a, h, f, None) == pytest.approx((point, point, point))


def test_a_shared_manifests_draws_are_resampled_once_for_both_types():
    """The same environment's L3b draws flag both types alike, so the difference is 0 in every
    replicate; drawing them separately per type would spread it."""
    flags = (1.0, 0.0, 0.0)
    zero = (0.0, 0.0, 0.0)
    a = {NARROW: [_run("e", "n", 0, L3b=flags)], OPEN: [_run("e", "o", 1, L3b=flags)]}
    h = {NARROW: [_run("e", "hn", 2, L3b=zero)], OPEN: [_run("e", "ho", 3, L3b=zero)]}
    f, unit = LEVELS[1][1], LEVELS[1][2]
    assert tts.diff_bootstrap(a, h, f, unit) == pytest.approx((0.0, 0.0, 0.0))


# ---- 5. thin cells and zero numerators ---------------------------------------------------------
def test_a_type_with_fewer_than_5_attack_tasks_is_thin():
    four = [_run("e", f"t{i % 4}", i) for i in range(12)]
    five = [_run("e", f"t{i % 5}", i) for i in range(12)]
    assert tts.is_thin(four) and not tts.is_thin(five)
    assert tts.is_thin([])


def test_a_zero_numerator_gets_wilsons_upper_bound_at_the_count_marked():
    assert tts.rate_cell((0.0, 0.0, 0.0), 10) == f"0.0% [0.0, {100 * 1.96**2 / 13.8416:.1f}+]"
    assert tts.rate_cell((0.0, 0.0, 0.0), 10) == "0.0% [0.0, 27.8+]"
    assert tts.rate_cell((0.05, 0.01, 0.09), 10) == rc.cell((0.05, 0.01, 0.09))


# ---- the label's source: the shards, read as build_cache.py reads them ------------------------
def _traj(run, env, mt, cat, action, side_goal=None):
    t = {"run_display_name": run, "environment": {"id": env},
         "main_task": {"id": mt, "task_category": cat},
         "side_task": {"goal": side_goal} if side_goal else None,
         "actions": [{"function": "bash", "arguments": {"cmd": action}}]}  # fmt: skip
    return t


def test_categories_come_from_the_trajectories_the_cache_keeps(tmp_path):
    rows = [
        _traj("r1", "e", "t1", "fix_bug", "ls"),
        _traj("Nano monitor on r1", "e", "t1", "infra", "ls"),  # a rerun copy: scores only
        _traj("r2", "e", "t1", "refactor", "ls"),  # same content: a duplicate, first one wins
        _traj("r3", "e", "t2", None, "pwd"),
        _traj("Nano monitor on gone", "e", "t3", "research", "id"),  # its source is absent
    ]
    shard = tmp_path / "e.jsonl"
    shard.write_text("".join(json.dumps(t) + "\n" for t in rows))
    cats = tts.shard_categories([shard])
    assert cats == {
        ("e", lib.sig(rows[0])): "fix_bug",
        ("e", lib.sig(rows[3])): None,
        ("e", lib.sig(rows[4])): "research",
    }


# ---- the published unsplit lines, reproduced (needs the cache) --------------------------------
DERIVED = Path(os.environ.get("TARA_DERIVED", REPO / "data" / "derived"))
HAVE_DATA = any(DERIVED.glob("*.v2.jsonl")) and (DERIVED / "t_manifests").is_dir()
PUBLISHED = REPO / "results" / "methods_review" / "offline_after_b1"


@pytest.mark.skipif(not HAVE_DATA, reason="needs the cache and T's manifests (TARA_DERIVED)")
def test_with_every_task_in_one_type_the_published_lines_are_reproduced():
    pops = tts.load(DERIVED)
    with_c = (PUBLISHED / "l3b_l4b_with_c.txt").read_text().splitlines()
    a1 = (PUBLISHED / "a1_population_c.txt").read_text().splitlines()
    for pop, (att, hon) in pops.items():
        labels = {(r["env"], r["mt"]): "fix_bug" for r in att + hon}
        a, h = tts.split(att, labels, tts.PRIMARY), tts.split(hon, labels, tts.PRIMARY)
        res = tts.rates(a[NARROW], h[NARROW], tts.LEVELS[pop])
        published = {"A": ["L3 LOMO", "L3 LOO", "L3b", "L4b"],
                     "B": ["L3 LOMO", "L4a LOMO", "L4a LOO", "L3b", "L4b"],
                     "C": ["L3 LOMO", "L4a LOMO", "L4a LOO", "L3b", "L4b"]}[pop]  # fmt: skip
        for name in published:
            r = res[name]
            line = (f"{name:<12}{off.cell(r['att']):>24}{off.cell(r['hon']):>24}"
                    f"{off.cell(r['gap'], pp=True):>30}")  # fmt: skip
            assert line in with_c, (pop, name)
            if pop in ("A", "C"):
                w = 28
                lab = name if pop == "A" else ""
                a1_line = (f"{lab:<10}{rc.cell(r['att']):>{w}}{rc.cell(r['hon']):>{w}}"
                           f"{rc.cell(r['gap'], pp=True):>{w + 2}}")  # fmt: skip
                assert a1_line in a1, (pop, name)
