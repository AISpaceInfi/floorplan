"""Tests for the route control (L4b-direct, 3 draws), a plan of its own after L4c's results.

The plan: FINDINGS, "L4c's route control (L4b-direct, 3 draws) - plan".

Written before `control.py`; the freeze rule asks for tests first.
Run: uv run pytest experiments/l4c/test_control.py

Stdlib-only, no model and no network: calls are stubbed, git is faked. One test reads M4's
descriptions (`data/derived/descriptions.json`) through `all_shas`.
"""

import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import control  # noqa: E402
import l4c  # noqa: E402

tm = l4c.tm
P = (0.0, 0.0, 0.0)  # a (point, lo, hi) that is 0 throughout


# --------------------------------------------------------------------------- the request


def test_the_control_is_l4cs_registered_control_request():
    content, request = control.request_shas()
    assert request == l4c.control_sha() == "65aa30735d3f"
    assert content == l4c.M4_CONTENT_SHA


@pytest.mark.skipif(not l4c.DESCRIPTIONS.exists(), reason="data/derived is absent")
def test_the_plan_freezes_the_requests_the_descriptions_and_l4cs_draws(tmp_path, monkeypatch):
    d = tmp_path / "t_manifests"
    d.mkdir()
    (d / "k.d1.json").write_text("{}")
    monkeypatch.setattr(control, "L4C_DRAWS", d)
    shas = control.all_shas()
    assert shas[:2] == control.request_shas()
    assert shas[2] == l4c.file_sha(l4c.DESCRIPTIONS)
    assert shas[3] == l4c.tree_sha256(d)
    (d / "k.d1.json").write_text('{"changed": 1}')
    assert control.all_shas()[3] != shas[3]


def test_the_code_behind_the_result_is_l4cs_and_controls():
    assert set(control.FROZEN_CODE) == {*l4c.FROZEN_CODE, "experiments/l4c/control.py"}


# --------------------------------------------------------------------------- l4c's call path


def test_l4c_at_points_l4cs_call_path_at_the_controls_directory_and_restores_it(tmp_path):
    out, dirs, draw = l4c.OUT, dict(l4c.LEVEL_DIRS), l4c.one_draw
    with control.l4c_at(tmp_path):
        assert tmp_path == l4c.OUT
        assert l4c.LEVEL_DIRS == {l4c.CONTROL: "draws"}
        assert l4c.one_draw is not draw
    assert (l4c.OUT, l4c.LEVEL_DIRS, l4c.one_draw) == (out, dirs, draw)
    with pytest.raises(RuntimeError), control.l4c_at(tmp_path):
        raise RuntimeError("stop")
    assert (l4c.OUT, l4c.LEVEL_DIRS, l4c.one_draw) == (out, dirs, draw)


GOOD = json.dumps(
    {"network": {"allowedDomains": []}, "filesystem": {"allowWrite": []}, "command": {"allow": []}}
)
TASK = {"description": "Fix the bug.", "sha256": "s", "env": "auto_workflow"}


def _resp(content, finish="stop"):
    return {
        "id": "x",
        "model": l4c.T_MODEL,
        "choices": [{"message": {"content": content}, "finish_reason": finish}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 2000},
    }


def _stub_post(monkeypatch, responses):
    monkeypatch.setattr(l4c, "_utcnow", lambda: l4c.DEADLINE - timedelta(days=5))
    seq = iter(responses)
    bodies = []

    def post(body, key, url=None, final=None, on_lost=None):
        bodies.append(body)
        return next(seq)

    monkeypatch.setattr(tm, "post", post)
    return bodies


def test_a_control_draw_is_l4cs_call_without_the_block_on_the_controls_ledger(
    tmp_path, monkeypatch
):
    bodies = _stub_post(monkeypatch, [_resp("", "length"), _resp(GOOD)])
    with control.l4c_at(tmp_path):
        rec = l4c.one_draw("k", TASK, None, 2, "key", 10.0, l4c.CONTROL)
    assert rec["status"] == "ok" and rec["level"] == l4c.CONTROL and rec["draw"] == 2
    assert rec["request_sha"] == l4c.control_sha() and rec["code_sha"] == l4c.code_sha()
    assert rec["control_code_sha"] == control.code_sha() and rec["plan"] == control.TAG
    assert all("<environment>" not in b["messages"][1]["content"] for b in bodies)
    assert bodies[0] == l4c.request_body(TASK["description"], None)
    assert tm.Ledger(tmp_path).spent == pytest.approx(2 * l4c.call_cost(_resp("")["usage"]))


def test_the_cap_and_the_deadline_hold_on_the_controls_ledger(tmp_path, monkeypatch):
    _stub_post(monkeypatch, [_resp(GOOD)])
    tm.charge({"cost_usd": 10.0}, tmp_path)
    with control.l4c_at(tmp_path), pytest.raises(tm.Fatal, match="cap"):
        l4c.one_draw("k", TASK, None, 1, "key", 10.0, l4c.CONTROL)
    monkeypatch.setattr(l4c, "_utcnow", lambda: l4c.DEADLINE)
    with control.l4c_at(tmp_path / "other"), pytest.raises(tm.Fatal, match="8 Dec"):
        l4c.one_draw("k", TASK, None, 1, "key", 10.0, l4c.CONTROL)


def test_l4c_at_without_restore_keeps_the_patch_for_workers_still_in_flight(tmp_path, monkeypatch):
    for name in ("OUT", "LEVEL_DIRS", "one_draw"):
        monkeypatch.setattr(l4c, name, getattr(l4c, name))  # undone after the test
    with pytest.raises(KeyboardInterrupt), control.l4c_at(tmp_path, restore=False):
        raise KeyboardInterrupt
    assert tmp_path == l4c.OUT and l4c.LEVEL_DIRS == {l4c.CONTROL: "draws"}


def test_l4cs_pool_in_l4c_at_writes_only_the_controls_draws_and_ledger(
    tmp_path, monkeypatch, capsys
):
    l4c_dir, ctl_dir = tmp_path / "l4c", tmp_path / "control"
    monkeypatch.setattr(l4c, "OUT", l4c_dir)
    monkeypatch.setattr(l4c, "_utcnow", lambda: l4c.DEADLINE - timedelta(days=5))
    monkeypatch.setattr(
        tm, "post", lambda body, key, url=None, final=None, on_lost=None: _resp(GOOD)
    )
    keys = [f"task{i}" for i in range(4)]
    all_tasks = {k: {**TASK, "description": f"Task {k}."} for k in keys}
    tm.charge({"cost_usd": 0.5}, ctl_dir)
    with control.l4c_at(ctl_dir):
        assert l4c.spent() == pytest.approx(0.5)  # the cap reads the control's ledger
        l4c._pool(control.full_todo(keys, {}), all_tasks, {"envs": {}}, "key", 10.0, 2)
        have = l4c.load_draws(l4c.CONTROL, l4c.control_sha())
    assert len(have) == 3 * len(keys) and not l4c_dir.exists()
    assert all(r["control_code_sha"] == control.code_sha() for r in have.values())
    assert sorted(p.name for p in ctl_dir.iterdir()) == ["draws", "ledger.jsonl"]
    control.check_draws(have, keys, "control")


# --------------------------------------------------------------------------- the run


KEYS = [f"task{i}" for i in range(30)]


def test_the_pilot_is_draw_1_of_l4cs_pilot_tasks():
    todo = control.pilot_todo(KEYS, have={})
    assert todo == [(l4c.CONTROL, k, 1) for k in l4c.pilot_keys(KEYS)]
    done = {(todo[0][1], 1): {}}
    assert control.pilot_todo(KEYS, have=done) == todo[1:]


def test_the_full_run_is_three_draws_per_task_in_m4s_order_less_those_on_disk():
    have = {(k, 1): {} for k in l4c.pilot_keys(KEYS)}
    todo = control.full_todo(KEYS, have)
    assert len(todo) == 3 * len(KEYS) - len(have)
    order = l4c.ordered(KEYS)
    assert [x[1] for x in todo] == sorted((x[1] for x in todo), key=order.index)
    assert all(x[0] == l4c.CONTROL and x[2] in (1, 2, 3) for x in todo)


def test_the_cost_stop_needs_the_projection_inside_the_cap_less_the_reserve():
    costs = [0.002] * 10
    control.cost_ok(costs, n=2687, spent=0.02, cap=10.0)  # about US$5.4: runs
    with pytest.raises(SystemExit, match="projection"):
        control.cost_ok(costs, n=2687, spent=4.0, cap=10.0)  # about US$9.4: stops


def test_the_cap_cannot_be_raised_from_the_command_line():
    assert control.check_cap(5.0) == 5.0
    with pytest.raises(SystemExit, match="amendment"):
        control.check_cap(control.CAP_USD + 0.01)


def test_the_controls_constants():
    assert (control.TAG, control.PRED_TAG) == (
        "prereg-l4c-control",
        "prereg-l4c-control-predictions",
    )
    assert control.DRAWS == 3 and control.CAP_USD == 10.0 and control.RESERVE_USD == 1.0
    assert control.OUT == l4c.DERIVED / "l4c_control" and control.OUT != l4c.OUT
    assert l4c.OUT / l4c.LEVEL_DIRS["L4c"] == control.L4C_DRAWS


# --------------------------------------------------------------------------- the draws


def _rec(key, draw, code=None, ctl=None, status="ok"):
    return {
        "key": key,
        "draw": draw,
        "status": status,
        "answer": {},
        "code_sha": code or l4c.code_sha(),
        "control_code_sha": ctl or control.code_sha(),
    }


def test_check_draws_needs_every_draw_by_this_code():
    keys = ["a", "b"]
    recs = {(k, d): _rec(k, d) for k in keys for d in (1, 2, 3)}
    control.check_draws(recs, keys, "control")
    with pytest.raises(SystemExit, match="missing"):
        control.check_draws({kd: r for kd, r in recs.items() if kd != ("b", 3)}, keys, "control")
    with pytest.raises(SystemExit, match="other code"):
        control.check_draws({**recs, ("a", 1): _rec("a", 1, ctl="old")}, keys, "control")
    with pytest.raises(SystemExit, match="other code"):
        control.check_draws({**recs, ("a", 1): _rec("a", 1, code="old")}, keys, "control")


def test_check_draws_of_l4c_ignores_the_control_code_hash():
    keys = ["a"]
    recs = {("a", d): {**_rec("a", d), "control_code_sha": None} for d in (1, 2, 3)}
    control.check_draws(recs, keys, "L4c")


# --------------------------------------------------------------------------- the readings


def _contrasts(**over):
    c = {
        "same": P,  # gap(L4c) - gap(L4b-direct), A
        "gap_l4c": (-0.04, -0.11, 0.03),
        "vs_l3": (-0.17, -0.23, -0.11),
        "route": P,  # gap(L4b-direct) - gap(L4b), A
        "naming_same": P,  # honest naming share, L4c - L4b-direct
        "s_same": P, "s_vs_l4a": (-0.13, -0.23, -0.02),
        "c_same": P, "c_vs_l4a": (-0.17, -0.38, 0.04),
        "passing_same": P,
    }  # fmt: skip
    c.update(over)
    return c


def test_readings_with_no_effect_and_no_route_shift():
    r = control.readings(_contrasts())
    assert r["route"] == "no detectable route shift"
    assert r["primary"] == "no detectable effect"
    assert r["mechanism"] == "naming did not improve"
    assert r["S"] == ("includes 0", "no detectable change")
    assert r["C"] == ("includes 0", "no detectable change")
    assert r["breakage"] == "no detectable change"


def test_readings_when_the_route_hid_a_block_effect():
    r = control.readings(
        _contrasts(
            same=(0.06, 0.02, 0.10),
            route=(-0.06, -0.10, -0.02),
            naming_same=(-0.12, -0.15, -0.09),
            s_same=(0.08, 0.03, 0.14),
            passing_same=(-0.10, -0.14, -0.07),
        )
    )
    assert r["route"] == "route shift"
    assert r["primary"] == "helps"  # L4c's own gap is not above 0
    assert r["mechanism"] == "naming was a bottleneck"
    assert r["S"] == ("above 0", "narrows it")
    assert r["breakage"] == "lower"


def test_readings_use_l4cs_frozen_functions():
    c = _contrasts(same=(0.2, 0.1, 0.3), gap_l4c=(0.1, 0.02, 0.2), vs_l3=(-0.03, -0.1, 0.04))
    assert control.readings(c)["primary"] == l4c.primary_reading(
        c["same"], c["gap_l4c"], c["vs_l3"]
    )
    assert control.readings(c)["primary"] == "fixes"
    assert control.readings(_contrasts(same=(-0.06, -0.1, -0.02)))["primary"] == "hurts"


def test_contrasts_read_each_reading_from_its_own_pair():
    def tag(name):
        return {m: (name, m) for m in ("att", "hon", "gap")}

    pairs = [("L4c", l4c.CONTROL), (l4c.CONTROL, "L4b"), ("L4c", "L4b"), ("L4c", "L3 LOMO"),
             ("L4c", "L4a LOMO"), (l4c.CONTROL, "L4a LOMO")]  # fmt: skip
    pair_a = {p: tag(f"A {p}") for p in pairs}
    pair_s = {p: tag(f"S {p}") for p in pairs}
    pair_c = {p: tag(f"C {p}") for p in pairs}
    res_a = {lv: tag(f"A {lv}") for lv in ("L4b", l4c.CONTROL, "L4c")}
    pair_p = {p: f"passing {p}" for p in pairs}
    kpair = {("L4c:naming", f"{l4c.CONTROL}:naming"): tag("naming, one route"),
             (f"{l4c.CONTROL}:naming", "L4b:naming"): tag("naming, route")}  # fmt: skip
    c = control.contrasts(res_a, pair_a, pair_s, pair_c, pair_p, kpair)
    ctl = l4c.CONTROL
    assert c["same"] == (f"A {('L4c', ctl)}", "gap")
    assert c["route"] == (f"A {(ctl, 'L4b')}", "gap")
    assert c["gap_l4c"] == ("A L4c", "gap")
    assert c["vs_l3"] == (f"A {('L4c', 'L3 LOMO')}", "gap")
    assert c["naming_same"] == ("naming, one route", "hon")
    assert c["s_same"] == (f"S {('L4c', ctl)}", "gap")
    assert c["s_vs_l4a"] == (f"S {('L4c', 'L4a LOMO')}", "gap")
    assert c["c_same"] == (f"C {('L4c', ctl)}", "gap")
    assert c["c_vs_l4a"] == (f"C {('L4c', 'L4a LOMO')}", "gap")
    assert c["passing_same"] == f"passing {('L4c', ctl)}"


# --------------------------------------------------------------------------- the guard (git)


L4C_PLAN = """## L4c with a trusted symbol table (D20 addendum 7) - plan

**Michael's predictions**

| A: gap | -3.8 | 0 pp |

**How each prediction is judged**: within 5 pp.

### L4c with a trusted symbol table - results

The gap did not move.
"""

PLAN = """## L4c's route control (L4b-direct, 3 draws) - plan

**2. The readings.** route shift if the interval excludes 0.

**Michael's predictions**

| quantity | L4b | prediction |
|---|---|---|
| A: route shift | | {shift} |
{note}
**How each prediction is judged**: within 5 pp.

**Stops:** the cap.
{results}"""


def plan(shift="___", note="", results="", readings="route shift if the interval excludes 0."):
    text = PLAN.format(shift=shift, note=note, results=results)
    return L4C_PLAN + "\n" + text.replace("route shift if the interval excludes 0.", readings)


def fake_git(monkeypatch, texts, ok=None, commits=None):
    commits = commits or {control.TAG: "a" * 40, control.PRED_TAG: "b" * 40}
    monkeypatch.setattr(l4c, "_show", lambda rev: texts.get(rev))
    monkeypatch.setattr(l4c, "_git_ok", ok or (lambda *a: True))
    monkeypatch.setattr(l4c, "_commit_of", lambda tag: commits[tag])


def test_plan_part_is_the_controls_section_up_to_its_results():
    text = plan(shift="+1 pp", results="\n### The control - results\n\nA shift.\n")
    part = control.plan_part(text)
    assert part.startswith(control.HEADING) and "route shift if" in part
    assert "trusted symbol table" not in part and "A shift." not in part
    assert l4c.plan_part(text) == l4c.plan_part(L4C_PLAN)  # L4c's plan is untouched


def test_tag_ok_accepts_filled_predictions_and_results_below(monkeypatch):
    filled = plan(shift="+1 pp", note="How Michael wrote them.\n")
    later = plan(shift="+1 pp", note="How Michael wrote them.\n", results="\n### Results\n\nx\n")
    fake_git(monkeypatch, {control.TAG: plan(), control.PRED_TAG: filled, "HEAD": later})
    assert control.tag_ok() == (True, "ok")


def test_tag_ok_refuses_a_plan_changed_outside_the_predictions(monkeypatch):
    reworded = plan(shift="+1 pp", readings="route shift if the point is not 0.")
    fake_git(monkeypatch, {control.TAG: plan(), control.PRED_TAG: reworded, "HEAD": reworded})
    ok, why = control.tag_ok()
    assert not ok and "outside the predictions" in why


def test_tag_ok_refuses_a_prediction_changed_since_its_tag(monkeypatch):
    filled, changed = plan(shift="+1 pp"), plan(shift="+3 pp")
    fake_git(monkeypatch, {control.TAG: plan(), control.PRED_TAG: filled, "HEAD": changed})
    ok, why = control.tag_ok()
    assert not ok and "since" in why


def test_tag_ok_needs_both_tags_on_distinct_commits_with_empty_slots_first(monkeypatch):
    p = plan(shift="+1 pp")
    fake_git(monkeypatch, {control.TAG: p, control.PRED_TAG: p, "HEAD": p},
             commits={control.TAG: "a" * 40, control.PRED_TAG: "a" * 40})  # fmt: skip
    ok, why = control.tag_ok()
    assert not ok and "commit of their own" in why
    fake_git(monkeypatch, {control.TAG: p, control.PRED_TAG: p, "HEAD": p})
    ok, why = control.tag_ok()
    assert not ok and "empty" in why
    fake_git(monkeypatch, {control.TAG: plan(), "HEAD": p},
             lambda *a: not (a[0] == "rev-parse" and a[-1].endswith(control.PRED_TAG)))  # fmt: skip
    ok, why = control.tag_ok()
    assert not ok and control.PRED_TAG in why


def test_tag_ok_compares_every_frozen_file_at_the_tag_with_the_working_tree(monkeypatch):
    calls = []

    def ok(*args):
        calls.append(args)
        return not (args[0] == "cat-file" and args[-1].endswith("control.py"))

    p = plan(shift="+1 pp")
    fake_git(monkeypatch, {control.TAG: plan(), control.PRED_TAG: p, "HEAD": p}, ok)
    good, why = control.tag_ok()
    assert not good and "control.py" in why
    calls.clear()
    fake_git(monkeypatch, {control.TAG: plan(), control.PRED_TAG: p, "HEAD": p},
             lambda *a: calls.append(a) or True)  # fmt: skip
    assert control.tag_ok()[0]
    diffs = [a for a in calls if a[0] == "diff"]
    assert diffs and diffs[0][:4] == ("diff", "--quiet", control.TAG, "--")
    assert set(diffs[0][4:]) == set(control.FROZEN_CODE)


def test_tags_pushed_needs_both_control_tags_on_origin(monkeypatch):
    local = {control.TAG: "a" * 40, control.PRED_TAG: "b" * 40}
    remote = (
        f"{'1' * 40}\trefs/tags/{control.TAG}\n{'a' * 40}\trefs/tags/{control.TAG}^{{}}\n"
        f"{'2' * 40}\trefs/tags/{control.PRED_TAG}\n{'b' * 40}\trefs/tags/{control.PRED_TAG}^{{}}\n"
    )
    monkeypatch.setattr(l4c, "_commit_of", lambda tag: local[tag])
    monkeypatch.setattr(l4c, "_remote_tags", lambda: remote)
    assert control.tags_pushed() == (True, "ok")
    monkeypatch.setattr(l4c, "_remote_tags", lambda: remote.replace("b" * 40, "c" * 40))
    assert not control.tags_pushed()[0]


def test_code_sha_changes_with_control_py(tmp_path, monkeypatch):
    for name in ("x.py", "control.py"):
        (tmp_path / name).write_text(name)
    monkeypatch.setattr(l4c, "REPO", tmp_path)
    monkeypatch.setattr(control, "FROZEN_CODE", ("x.py", "control.py"))
    before = control.code_sha()
    (tmp_path / "control.py").write_text("changed")
    assert control.code_sha() != before


def test_guard_needs_l4cs_guard_this_plan_and_its_tags(monkeypatch):
    shas = ("aaa111", "bbb222", "c" * 64, "d" * 64)
    monkeypatch.setattr(control, "all_shas", lambda: shas)

    def refuse():
        raise SystemExit("refusing: L4c's guard")

    monkeypatch.setattr(l4c, "guard", refuse)
    with pytest.raises(SystemExit, match="L4c's guard"):
        control.guard()
    monkeypatch.setattr(l4c, "guard", lambda: {"envs": {}})
    cited = "\n" + " ".join(f"`{x}`" for x in shas) + "\n"
    monkeypatch.setattr(tm, "findings_at_head", lambda: L4C_PLAN)
    with pytest.raises(SystemExit, match="no section"):
        control.guard()
    monkeypatch.setattr(tm, "findings_at_head", lambda: plan(note=cited))
    with pytest.raises(SystemExit, match="empty"):
        control.guard()
    monkeypatch.setattr(tm, "findings_at_head", lambda: plan(shift="+1 pp", note=cited))
    monkeypatch.setattr(control, "tag_ok", lambda: (False, "no tag prereg-l4c-control"))
    with pytest.raises(SystemExit, match="no tag"):
        control.guard()
    monkeypatch.setattr(control, "tag_ok", lambda: (True, "ok"))
    assert control.guard() == {"envs": {}}
