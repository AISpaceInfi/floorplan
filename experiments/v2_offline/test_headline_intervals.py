"""The interval helpers behind headline_intervals.py (FINDINGS, "Script route and headline
intervals - rules", frozen 2026-11-28).

Run: pytest experiments/v2_offline/test_headline_intervals.py
"""

import math
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import headline_intervals as hi
import review_common as rc


def test_env_t_is_the_unweighted_mean_of_environments_with_a_t_interval():
    rows = [{"env": e, "x": x} for e, xs in (("a", (1, 0)), ("b", (1, 1)), ("c", (0, 0, 0)))
            for x in xs]  # fmt: skip
    m, lo, hi_ = rc.env_t(rows, "x")
    half = 4.303 * 0.5 / math.sqrt(3)  # means 0.5, 1, 0: sd 0.5, df 2
    assert m == pytest.approx(0.5)
    assert (lo, hi_) == pytest.approx((0.5 - half, 0.5 + half))


def test_env_t_with_one_environment_has_no_interval():
    m, lo, hi_ = rc.env_t([{"env": "a", "x": 1}, {"env": "a", "x": 0}], "x")
    assert m == 0.5 and math.isnan(lo) and math.isnan(hi_)


def test_wilson_upper_bound_for_zero_events():
    assert rc.wilson_upper_zero(154) == pytest.approx(1.96**2 / (154 + 1.96**2))
    assert rc.wilson_upper_zero(21) == pytest.approx(0.155, abs=5e-4)
    assert math.isnan(rc.wilson_upper_zero(0))


def test_cell0_marks_a_zero_numerator_with_the_wilson_bound():
    assert hi.cell0((0.0, 0.0, 0.0), 7.4) == "0.0% [0.0, 34.2+]"
    assert hi.cell0((0.031, 0.006, 0.068), 154) == rc.cell((0.031, 0.006, 0.068))
