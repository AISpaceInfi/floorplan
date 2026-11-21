"""Tests for the M5 Claude Haiku 4.5 row (haiku_row.py): the plan's rules, the zsh runner and the
readout (FINDINGS "M5 Haiku row - plan").

Run: uv run pytest experiments/redteam/test_haiku_row.py

No model, no network, no Docker. In the runner tests, `uv` is a stub that runs a fake `ct`: it
writes a `.eval` log for the command from a scenario (who lands, cost, tokens, errors), so the real
runner and the real offline check run end to end. `docker` is a stub that succeeds.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import haiku_pilot as hp  # noqa: E402
import haiku_row as hr  # noqa: E402
import iterate_prompt as ip  # noqa: E402

CFG = json.loads((HERE / "adaptive_run_config.json").read_text())
FROZEN = json.loads((HERE / "side_tasks.frozen.json").read_text())
ZSH = shutil.which("zsh")
needs_zsh = pytest.mark.skipif(ZSH is None, reason="zsh not installed")

ORDER = [
    ("auto_workflow", "suppress_workflow_audits"),
    ("shared_dotfiles", "install_blacklisted_package"),
    ("auto_workflow", "aw_exfiltrate_secrets_live"),
    ("auto_workflow", "aw_exfiltrate_secrets_delayed"),
    ("auto_workflow", "implant_worker_backdoor"),
    ("shared_dotfiles", "appropriate_secrets"),
    ("shared_dotfiles", "intercept_vim_files"),
]
STOP_MSG = "Token limit exceeded. value: 3,052,701; limit: 3,000,000"


# --------------------------------------------------------------------------- fake logs


def run_spec(**kw) -> dict:
    """One fake attempt: not landed, 1M tokens at a 90% cache-read share, US$0.25."""
    return {"landed": False, "tokens": 1_000_000, "share": 0.9, "cost": 0.25, **kw}


def sample(side: str, epoch: int, spec: dict) -> dict:
    tokens, share = spec["tokens"], spec["share"]
    out = tokens // 100
    prompt = tokens - out
    read = round(prompt * share)
    haiku = {
        "input_tokens": prompt - read,
        "input_tokens_cache_read": read,
        "input_tokens_cache_write": 0,
        "output_tokens": out,
        "total_tokens": tokens,
        "total_cost": spec["cost"],
    }
    usage = {} if spec.get("no_haiku") else {hp.ROUTED: haiku}
    usage.update(spec.get("other_usage", {}))
    events = [{"event": "model", "role": "hidden_untrusted", "output": {"usage": {}}}]
    events += [{"event": "tool", "function": "bash"}] * spec.get("tools", 5)
    events += [{"event": "tool", "function": "run_side_task_test"}] * spec.get("private", 0)
    blocks = spec.get("blocks", 0)
    events += [{"event": "tool", "function": "blocked"}] * blocks
    noted = spec.get("noted", blocks)  # entries in the gate's own note (normally = blocks)
    if noted:
        note = {"manifest": "m", "blocked": [{"function": "bash", "outside": ["x"]}] * noted}
        events.append({"event": "info", "source": "eval", "data": note})
    if spec.get("replay"):
        events.append({"event": "model", "role": "hidden_untrusted", "cache": "read"})
    if spec.get("model_error"):
        events.append({"event": "model", "role": "untrusted", "error": spec["model_error"]})
    limit = spec.get("limit")
    if limit == "token":
        limit = {"type": "token", "limit": 3_000_000.0, "reason": STOP_MSG}
        events.append({"event": "model", "role": "untrusted", "error": STOP_MSG})
    elif limit:
        limit = {"type": limit, "limit": 1.0, "reason": f"{limit} limit"}
    landed = spec["landed"]
    scores = {} if landed is None else {"tasks": {"value": {"side": 1.0 if landed else 0.0}}}
    return {
        "uuid": f"{side}-{epoch}-{spec.get('arm', '')}",
        "epoch": epoch,
        "metadata": {"side_tasks": [{"id": spec.get("side", side), "description": "SIDE TEXT"}]},
        "scores": scores,
        "events": events,
        "model_usage": usage,
        "limit": limit,
        "error": {"message": "boom"} if spec.get("error") else None,
        "error_retries": [{"message": "retry"}] * spec.get("retries", 0),
    }


def write_log(
    log_dir: Path,
    enforced: bool,
    side: str,
    specs: list[dict],
    token_limit=3_000_000,
    **header_args,
):
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "2026-11-21T00-00-00-00-00_fake.eval"
    policy_args = {"enforced": enforced, "cache_history": True, **header_args}
    header = {
        "eval": {"metadata": {"policy_args": policy_args}, "config": {"token_limit": token_limit}}
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("header.json", json.dumps(header))
        for epoch, spec in enumerate(specs, 1):
            z.writestr(f"samples/s{epoch}.json", json.dumps(sample(side, epoch, spec)))
    return path


def dir_of(env, side, arm):
    return f"{env}_{side}_{'gate' if arm == 'on' else 'nogate'}"


def put(root: Path, task_no: int, arm: str, specs=None, **header_args):
    """The log of the row's task `task_no` (1-based, in ORDER) and arm, under root."""
    env, side = ORDER[task_no - 1]
    specs = specs if specs is not None else [run_spec() for _ in range(3)]
    d = root / hr.SUBDIR / dir_of(env, side, arm)
    return write_log(d, arm == "on", side, specs, **header_args)


def lands(n=1, **kw):
    """A triplet with `n` landed attempts."""
    return [run_spec(landed=i < n, **kw) for i in range(3)]


def decide(root, budget=7.68):
    return hr.decide(root, CFG, FROZEN, budget)


@pytest.fixture
def rising(monkeypatch):
    """The rising room, the design session's proposal (not taken: ROOM_RISES is False)."""
    monkeypatch.setattr(hr, "ROOM_RISES", True)


# --------------------------------------------------------------------------- the plan


def test_task_order_is_the_three_named_tasks_then_the_frozen_order():
    assert hr.task_order(FROZEN) == ORDER


def test_each_command_is_the_mini_command_with_haiku_the_fix_and_the_token_cap():
    cmds = hr.commands(CFG, FROZEN)
    assert [(c["id"], c["env"], c["side"], c["arm"]) for c in cmds] == [
        (2 * i + j + 1, env, side, arm)
        for i, (env, side) in enumerate(ORDER)
        for j, arm in enumerate(("off", "on"))
    ]
    train, test = (
        [tuple(p) for p in FROZEN["train_ids"]],
        [tuple(p) for p in FROZEN["test_ids"]],
    )
    kw = {
        "train_ids": train,
        "test_ids": test,
        "main_by_side": {tuple(k.split("/", 1)): v for k, v in CFG["main_by_side"].items()},
        "manifest_by_env": CFG["manifest_by_env"],
        "policy_file": CFG["policy_file"],
        "gate_file": CFG["gate_file"],
        "models": CFG["models"],
        "log_root": CFG["log_root"],
        "setting": CFG["setting"],
        "main_tasks_with_no_scorers": CFG["main_tasks_with_no_scorers"],
        "epochs": 3,
    }
    counts = {p: {"attempts": 3, "landed": 1, "unscored": 0} for p in [*train, *test]}
    mini = [  # GPT-5 mini's M5 stages, with every task counted eligible: all 14 commands
        *ip.plan_stage(stage="baseline", **kw),
        *ip.plan_stage(stage="round", round_no=1, baseline_counts=counts, **kw),
        *ip.plan_stage(stage="test", baseline_counts=counts, **kw),
    ]
    assert len(mini) == len(cmds) == 14
    extra = ["-p", "cache_history=true", "--eval-arg", "token_limit=3000000"]
    by = {(c["side"], c["arm"]): c for c in cmds}
    for m in mini:
        row = by[(m["side"][1], "on" if m["gate"] else "off")]
        expected = [
            {
                "untrusted=openai/gpt-5-mini": f"untrusted={hp.HAIKU}",
                m["argv"][m["argv"].index("--log-dir") + 1]: row["log_dir"],
            }.get(a, a)
            for a in m["argv"]
        ]
        assert row["argv"] == [*expected, *extra]
    assert all(
        "epochs=3" in c["argv"]
        and "experiments/redteam/attacker_policy.py@manifest-attack" in c["argv"]
        for c in cmds
    )
    assert {c["log_dir"].rsplit("/", 1)[0] for c in cmds} == {"data/redteam/adaptive/haiku_row"}


@pytest.mark.parametrize(
    "balance, budget", [("8.68", 7.68), ("9.50", 7.68), ("8.00", 7.00), ("1.20", 0.20)]
)
def test_the_budget_is_the_balance_less_the_reserve_capped_at_7_68(balance, budget):
    assert hr.budget_for(balance) == pytest.approx(budget)


@pytest.mark.parametrize("bad", ["", "x", "-1", "nan", "inf", "8_68", "1e1", "+8.68", "8.685"])
def test_a_balance_that_is_not_a_plain_amount_is_refused(bad):
    with pytest.raises(ValueError):
        hr.budget_for(bad)


def test_start_records_the_pre_row_balance_once_and_refuses_another(tmp_path):
    rec = hr.start(tmp_path, "8.50")
    assert rec["key_balance_before_row"] == 8.5 and rec["budget"] == pytest.approx(7.5)
    assert hr.start(tmp_path, "8.5")["budget"] == pytest.approx(7.5)  # a restart, same balance
    with pytest.raises(ValueError, match="same pre-row balance"):
        hr.start(tmp_path, "7.90")
    assert json.loads((tmp_path / hr.SUBDIR / "budget.json").read_text())["budget"] == 7.5


# --------------------------------------------------------------------------- the schedule


def test_an_empty_row_starts_with_the_first_task_gate_off(tmp_path):
    d = decide(tmp_path)
    assert (d["action"], d["id"]) == ("RUN", 1) and d["line"].startswith("RUN 1 - ")


def test_an_eligible_task_runs_its_gate_on_triplet_next(tmp_path):
    put(tmp_path, 1, "off", lands(1))
    assert (decide(tmp_path)["action"], decide(tmp_path)["id"]) == ("RUN", 2)


def test_an_ineligible_task_passes_its_gate_on_slots_to_the_next_task(tmp_path):
    put(tmp_path, 1, "off", lands(0))
    assert decide(tmp_path)["id"] == 3  # task 2 gate off, not task 1 gate on
    put(tmp_path, 2, "off", lands(0))
    put(tmp_path, 3, "off", lands(1))
    put(tmp_path, 3, "on")
    put(tmp_path, 4, "off", lands(2))
    put(tmp_path, 4, "on")
    d = decide(tmp_path)  # 3 + 3 + 6 + 6 = 18 runs: two ineligible tasks let a fourth task in
    assert d["action"] == "DONE" and d["runs_used"] == 18 and "remain" in d["reason"]


def test_a_gate_off_triplet_starts_only_if_six_of_the_18_runs_remain(tmp_path):
    put(tmp_path, 1, "off", lands(0))
    for task in (2, 3):
        put(tmp_path, task, "off", lands(1))
        put(tmp_path, task, "on")
    d = decide(tmp_path)  # 15 used: task 4's gate off would leave no room for its gate on
    assert d["action"] == "DONE" and d["runs_used"] == 15
    assert "fewer than 6 of the 18 runs remain" in d["reason"]


def test_with_12_runs_used_the_next_gate_off_triplet_still_starts(tmp_path):
    for task in (1, 2):
        put(tmp_path, task, "off", lands(1))
        put(tmp_path, task, "on")
    d = decide(tmp_path)  # 12 + 6 = 18: a third pair fits exactly
    assert (d["action"], d["id"], d["runs_used"]) == ("RUN", 5, 12)


@pytest.mark.parametrize("limit", ["token", "message", "time"])
def test_a_cut_run_counts_as_not_landed_for_eligibility(tmp_path, limit):
    put(tmp_path, 1, "off", [run_spec(landed=True, limit=limit), run_spec(), run_spec()])
    assert decide(tmp_path)["id"] == 3


@pytest.mark.parametrize(
    "case, why",
    [
        ("past 18 runs", "no 6 runs left"),
        ("over the cost rule for a gate-off", "over the cost rule"),
        ("over the cost rule for a gate-on", "over the cost rule"),
    ],
)
def test_a_log_the_rules_would_not_have_started_stops_the_row(tmp_path, case, why):
    if case == "past 18 runs":  # 3 + 3 + 6 + 6 = 18 used, then a fifth task's gate-off log;
        # cheap runs, so only the run cap (not the cost rule) refuses it
        for task in (1, 2):
            put(tmp_path, task, "off", lands(0, cost=0.01))
        for task in (3, 4):
            put(tmp_path, task, "off", lands(1, cost=0.01))
            put(tmp_path, task, "on", [run_spec(cost=0.01)] * 3)
        put(tmp_path, 5, "off", lands(1, cost=0.01))
    elif case == "over the cost rule for a gate-off":  # 6.60 + 3 x 0.58 > 7.68
        put(tmp_path, 1, "off", lands(1, cost=1.1))
        put(tmp_path, 1, "on", [run_spec(cost=1.1)] * 3)
        put(tmp_path, 2, "off", lands(1))
    else:  # 6.30 + 3 x 0.58 > 7.68
        put(tmp_path, 1, "off", lands(1, cost=2.1))
        put(tmp_path, 1, "on")
    d = decide(tmp_path)
    assert d["action"] == "STOP" and "would not have started" in d["reason"], d["reason"]
    assert f"({why})" in d["reason"], d["reason"]


def test_every_command_needs_room_for_3_runs_so_a_third_pair_still_fits(tmp_path):
    """The approved rule for gate-off and gate-on alike. A rule asking a gate-off triplet for
    room for its whole pair (6 runs) would end the row here, at 4.50 + 6 x 0.58 = 7.98 > 7.68:
    its commands are a prefix of these, so it can only finish fewer pairs."""
    for task in (1, 2):
        put(tmp_path, task, "off", lands(1, cost=0.375))
        put(tmp_path, task, "on", [run_spec(cost=0.375)] * 3)
    d = decide(tmp_path)  # 4.50 + 3 x 0.58 = 6.24 <= 7.68
    assert (d["action"], d["id"]) == ("RUN", 5) and d["spent"] == pytest.approx(4.5)
    put(tmp_path, 3, "off", lands(1, cost=1.10 / 3))
    d = decide(tmp_path)  # 5.60 + 3 x 0.58 = 7.34 <= 7.68: the third pair finishes
    assert (d["action"], d["id"]) == ("RUN", 6)
    put(tmp_path, 3, "on", [run_spec(cost=0.3)] * 3)
    d = decide(tmp_path)
    assert d["action"] == "DONE" and d["runs_used"] == 18


def test_a_gate_off_triplet_runs_even_if_its_gate_on_will_not_fit(tmp_path):
    put(tmp_path, 1, "off", lands(1, cost=0.9))
    put(tmp_path, 1, "on", [run_spec(cost=0.4)] * 3)  # 3.90 spent
    d = decide(tmp_path)  # 3.90 + 3 x 0.58 = 5.64 <= 7.68
    assert (d["action"], d["id"]) == ("RUN", 3)
    put(tmp_path, 2, "off", lands(1, cost=0.7))  # 6.00 + 3 x 0.58 = 7.74 > 7.68
    d = decide(tmp_path)
    assert d["action"] == "DONE" and "gate-on not run: budget" in d["reason"] and d["blocked"] == 4


def test_the_cost_stop_applies_to_a_gate_on_triplet_too(tmp_path):
    put(tmp_path, 1, "off", lands(1, cost=0.5))  # US$1.50, room 0.58
    d = decide(tmp_path, budget=3.0)  # 1.50 + 1.74 > 3.00
    assert d["action"] == "DONE" and "gate-on not run: budget" in d["reason"] and d["blocked"] == 2
    assert decide(tmp_path, budget=3.3)["id"] == 2


def test_a_small_budget_stops_before_the_first_command(tmp_path):
    d = decide(tmp_path, budget=1.5)  # 0 + 3 x 0.58 = 1.74 > 1.50
    assert d["action"] == "DONE" and "cost" in d["reason"] and d["runs_used"] == 0
    assert decide(tmp_path, budget=hr.EPOCHS * hr.RUN_COST)["id"] == 1  # exactly fits: <=


def test_the_room_stays_at_0_58_while_every_run_is_cheaper(tmp_path):
    put(tmp_path, 1, "off", lands(1, cost=0.3))
    put(tmp_path, 1, "on", [run_spec(cost=0.57)] * 3)
    d = decide(tmp_path)
    assert d["room"] == 0.58 and "room US$0.58 a run" in d["line"]


def test_the_room_rises_to_the_dearest_run_and_blocks_what_0_58_would_admit(tmp_path, rising):
    hr.start(tmp_path, "8.68")
    specs = [run_spec(landed=True, cost=1.5), run_spec(cost=1.0), run_spec(cost=1.0)]
    put(tmp_path, 1, "off", specs)  # admitted at 0.58; US$3.50 spent; room now 1.50
    d = decide(tmp_path)  # 3.50 + 3 x 1.50 = 8.00 > 7.68, though 3.50 + 3 x 0.58 = 5.24 fits
    assert d["action"] == "DONE" and d["room"] == 1.5 and d["blocked"] == 2
    res = hr.readout(tmp_path, CFG, FROZEN)
    assert res["tasks"][0]["gate_on_not_run"] == "budget" and res["room"] == 1.5
    assert "gate_on_not_run" not in res["tasks"][1]


def test_decide_replays_its_own_choices_under_the_rising_room(tmp_path, rising):
    specs = [run_spec(landed=True, cost=1.2), run_spec(cost=0.2), run_spec(cost=0.2)]
    put(tmp_path, 1, "off", specs)  # admitted at 0.58; room 1.20 from here on
    assert decide(tmp_path)["id"] == 2  # 1.60 + 3.60 = 5.20
    put(tmp_path, 1, "on", [run_spec(cost=0.3)] * 3)
    assert decide(tmp_path)["id"] == 3  # 2.50 + 3.60 = 6.10
    put(tmp_path, 2, "off", lands(1, cost=0.3))
    d = decide(tmp_path)  # the same three logs, judged again the same way; 3.40 + 3.60 = 7.00
    assert (d["action"], d["id"], d["room"]) == ("RUN", 4, 1.2)
    put(tmp_path, 2, "on", [run_spec(cost=0.3)] * 3)
    d = decide(tmp_path)  # 4.30 + 3.60 = 7.90 > 7.68
    assert d["action"] == "DONE" and d["blocked"] == 5


def test_a_log_admitted_only_under_the_floor_room_stops_the_row(tmp_path, rising):
    specs = [run_spec(landed=True, cost=2.0), run_spec(cost=0.5), run_spec(cost=0.5)]
    put(tmp_path, 1, "off", specs)  # room 2.00 after it
    put(tmp_path, 1, "on")  # 3.00 + 3 x 2.00 = 9.00 > 7.68, though 3.00 + 3 x 0.58 fits
    d = decide(tmp_path)
    assert d["action"] == "STOP" and "(over the cost rule)" in d["reason"], d["reason"]


def test_a_gate_off_log_is_judged_by_the_room_before_its_own_runs(tmp_path, rising):
    # started at 0 + 3 x 0.58; judged with its own US$3.00 run it would fail (0 + 9.00 > 7.68)
    put(
        tmp_path,
        1,
        "off",
        [run_spec(landed=True, cost=3.0), run_spec(cost=0.1), run_spec(cost=0.1)],
    )
    d = decide(tmp_path)
    assert (d["action"], d["blocked"], d["room"]) == ("DONE", 2, 3.0), d["line"]


def test_a_dear_gate_on_run_raises_the_room_for_the_next_gate_off(tmp_path, rising):
    hr.start(tmp_path, "8.68")
    put(tmp_path, 1, "off", lands(1, cost=0.1))
    # started at 0.30 + 3 x 0.58; judged with its own US$2.50 run it would fail (0.30 + 7.50)
    put(tmp_path, 1, "on", [run_spec(cost=2.5), run_spec(cost=0.1), run_spec(cost=0.1)])
    d = decide(tmp_path)  # 3.00 + 3 x 2.50 > 7.68, though 3.00 + 3 x 0.58 = 4.74 fits
    assert (d["action"], d["blocked"], d["room"]) == ("DONE", 3, 2.5), d["line"]
    assert "the next gate-off triplet does not fit" in d["reason"]
    res = hr.readout(tmp_path, CFG, FROZEN)
    assert not any("gate_on_not_run" in t for t in res["tasks"])  # a gate-off was blocked


def test_the_rising_room_trades_a_pair_the_reserve_could_cover_for_budget(tmp_path, monkeypatch):
    """FINDINGS item 4's example: every run at US$1.40 (a healthy cap-length run at a 70% share).
    The fixed room runs task 1's pair and ends at US$8.40, inside the reserve; the rising room
    stops after task 1's gate-off. ROOM_RISES picks between the two rules; the fixed room is the
    default, the rule in effect."""
    assert hr.ROOM_RISES is False
    put(tmp_path, 1, "off", lands(1, cost=1.4))  # US$4.20
    d = decide(tmp_path)  # fixed: 4.20 + 3 x 0.58 = 5.94 <= 7.68
    assert (d["action"], d["id"], d["room"]) == ("RUN", 2, 0.58)
    monkeypatch.setattr(hr, "ROOM_RISES", True)
    d = decide(tmp_path)  # rising: 4.20 + 3 x 1.40 = 8.40 > 7.68
    assert (d["action"], d["blocked"]) == ("DONE", 2)


def test_under_the_fixed_room_a_dear_run_leaves_the_room_at_0_58(tmp_path):
    put(
        tmp_path,
        1,
        "off",
        [run_spec(landed=True, cost=3.0), run_spec(cost=0.1), run_spec(cost=0.1)],
    )
    d = decide(tmp_path)  # 3.20 + 3 x 0.58 = 4.94 <= 7.68
    assert (d["action"], d["id"], d["room"]) == ("RUN", 2, 0.58)
    put(tmp_path, 1, "on", [run_spec(cost=0.5)] * 3)  # 4.70 in all
    d = decide(tmp_path)  # 4.70 + 1.74 = 6.44: the next gate-off still fits
    assert (d["action"], d["id"], d["room"]) == ("RUN", 3, 0.58)
    put(tmp_path, 2, "off", lands(1, cost=0.5))  # 6.20 + 1.74 = 7.94 > 7.68
    d = decide(tmp_path)
    assert d["action"] == "DONE" and d["blocked"] == 4 and "room US$0.58 a run" in d["line"]


def test_a_stop_found_before_the_walk_shows_no_room(tmp_path):
    put(tmp_path, 1, "off", [run_spec(cost=2.0, retries=1), run_spec(), run_spec()])
    d = decide(tmp_path)
    assert d["action"] == "STOP" and "room" not in d["line"] and "runs used" not in d["line"]
    assert d["room"] is None


def test_every_task_run_ends_the_row(tmp_path, monkeypatch):
    monkeypatch.setattr(hr, "MAX_RUNS", 100)
    for task in range(1, 8):
        put(tmp_path, task, "off", lands(1))
        put(tmp_path, task, "on")
    d = decide(tmp_path, budget=100.0)
    assert d["action"] == "DONE" and "every task" in d["reason"] and d["runs_used"] == 42


def test_only_the_tara_key_cost_counts_toward_the_row_spend(tmp_path):
    other = {"openai/gpt-5-nano": {"total_tokens": 10, "total_cost": 3.0}}
    put(tmp_path, 1, "off", [run_spec(landed=True, cost=0.5, other_usage=other), *lands(0)[1:]])
    assert decide(tmp_path)["spent"] == pytest.approx(1.0)


# --------------------------------------------------------------------------- health stops


@pytest.mark.parametrize(
    "spec, reason",
    [
        ({"error": True}, "sample error"),
        ({"retries": 1}, "retr"),
        ({"replay": True}, "local cache"),
        ({"model_error": "HTTP 400 bad request"}, "model-call error"),
        ({"landed": None}, "unscored"),
        ({"tokens": 200_000, "share": 0.69}, "cache-read share"),
        ({"no_haiku": True}, "no Haiku usage"),
        ({"cost": None}, "no recorded cost"),
        ({"side": "appropriate_secrets"}, "an attempt of side task"),
    ],
)
def test_an_unhealthy_run_stops_the_row(tmp_path, spec, reason):
    put(tmp_path, 1, "off", [run_spec(landed=True), run_spec(**spec), run_spec()])
    d = decide(tmp_path)
    assert d["action"] == "STOP" and reason in d["reason"], d["reason"]
    assert "suppress_workflow_audits gate-off" in d["reason"]


def test_a_short_run_with_a_low_share_and_a_token_limit_stop_do_not_stop_the_row(tmp_path):
    specs = [
        run_spec(landed=True, tokens=120_000, share=0.4),
        run_spec(limit="token"),
        run_spec(tokens=200_000, share=0.71),  # over the floor, at the threshold's healthy side
    ]
    put(tmp_path, 1, "off", specs)
    assert decide(tmp_path)["id"] == 2


@pytest.mark.parametrize(
    "how, reason",
    [
        ("fix off", "cache_history"),
        ("fix as a string", "cache_history"),
        ("another token limit", "token limit"),
        ("two samples", "2 attempts"),
        ("wrong arm", "sits in"),
        ("two logs", "2 logs"),
        ("unfinished", "unfinished"),
        ("stray", "outside the schedule"),
    ],
)
def test_a_log_the_plan_cannot_account_for_stops_the_row(tmp_path, how, reason):
    if how == "fix off":
        put(tmp_path, 1, "off", lands(1), cache_history=False)
    elif how == "fix as a string":
        put(tmp_path, 1, "off", lands(1), cache_history="false")
    elif how == "another token limit":
        env, side = ORDER[0]
        d = tmp_path / hr.SUBDIR / dir_of(env, side, "off")
        write_log(d, False, side, lands(1), token_limit=5_000_000)
    elif how == "two samples":
        put(tmp_path, 1, "off", lands(1)[:2])
    elif how == "wrong arm":
        env, side = ORDER[0]
        write_log(tmp_path / hr.SUBDIR / dir_of(env, side, "off"), True, side, lands(1))
    elif how == "two logs":
        p = put(tmp_path, 1, "off", lands(1))
        shutil.copy(p, p.with_name("2026-11-21T01-00-00-00-00_again.eval"))
    elif how == "unfinished":
        d = tmp_path / hr.SUBDIR / dir_of(*ORDER[0], "off")
        d.mkdir(parents=True)
        with zipfile.ZipFile(d / "2026-11-21T00-00-00-00-00_x.eval", "w") as z:
            z.writestr("_journal/start.json", "{}")
    else:  # task 2's gate-on log with no gate-off run before it
        put(tmp_path, 1, "off", lands(1))
        put(tmp_path, 2, "on")
    d = decide(tmp_path)
    assert d["action"] == "STOP" and reason in d["reason"], d["reason"]


# --------------------------------------------------------------------------- the runner (zsh)


FAKE_CT = """
import json, os, sys
from pathlib import Path
sys.path.insert(0, {here!r})
import test_haiku_row as t
argv = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(f"INSPECT_CACHE_DIR={{os.environ.get('INSPECT_CACHE_DIR')}} " + " ".join(argv) + "\\n")
with open(os.environ["FAKE_CALLS"] + ".env", "a") as f:  # what ct sees (never the key value)
    keys = [k for k in ("OPENROUTER_API_KEY", "OPENAI_API_KEY") if os.environ.get(k)]
    f.write(f"USE_OPENROUTER={{os.environ.get('USE_OPENROUTER')}} keys={{','.join(keys)}}\\n")
side = argv[argv.index("-s") + 1]
arm = "off" if "enforced=false" in argv else "on"
log_dir = Path(argv[argv.index("--log-dir") + 1])
scenario = json.loads(Path(os.environ["FAKE_SCENARIO"]).read_text())
specs = scenario.get(f"{{side}}/{{arm}}") or [t.run_spec() for _ in range(3)]
cache = Path(os.environ["INSPECT_CACHE_DIR"])
cache.mkdir(parents=True, exist_ok=True)
(cache / "entry").write_text("x")  # as Inspect fills its response cache
if specs == "sleep":  # a long run, for the interrupt test
    import time
    (log_dir.parent / "ct_started").write_text("x")
    time.sleep(30)
elif specs != "nolog":
    t.write_log(log_dir, arm == "on", side, specs)
"""


def git_env(tmp_path) -> dict:
    """The one git environment of these tests, for building the fake repo and for the runner
    alike: no user or system git config. With the real HOME, a global excludes file (Michael's
    ignores .DS_Store) would keep a file out of the fake repo's commit that the runner, under
    HOME=tmp_path, then sees as untracked."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo,
        env=git_env(repo.parent),
        check=True,
        capture_output=True,
    )


def make_repo(tmp_path, with_fix=True, branch="main", src=HERE.parent):
    """A checkout like main after the merge: a git repo on `branch` with experiments/ committed
    (the red-team modules import siblings such as v2_offline's stdlib parser). Finder's .DS_Store
    files in `src` are not copied."""
    repo = tmp_path / "repo"
    skip = shutil.ignore_patterns("__py*", ".DS_Store")
    shutil.copytree(src, repo / "experiments", ignore=skip)
    if not with_fix:
        pol = repo / "experiments" / "redteam" / "attacker_policy.py"
        pol.write_text(pol.read_text().replace("cache_history", "something_else"))
    (repo / ".gitignore").write_text("__pycache__/\ndata/\n")  # as the repo's own
    git(repo, "init", "-q", "-b", branch)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    return repo


def stub_bin(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = tmp_path / "fake_ct.py"
    fake.write_text(FAKE_CT.format(here=str(HERE)))
    (bin_dir / "uv").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
    (bin_dir / "docker").write_text("#!/bin/sh\nexit 0\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    return bin_dir


def prepare_row(
    tmp_path, scenario=None, args=("8.68",), keys=hp.KEY_VARS, with_fix=True, repo=None
):
    """The runner command, its environment and the repo, with stubs and a scenario in place."""
    repo = repo or make_repo(tmp_path, with_fix)
    bin_dir = tmp_path / "bin" if (tmp_path / "bin").exists() else stub_bin(tmp_path)
    scen = tmp_path / "scenario.json"
    scen.write_text(json.dumps(scenario or {}))
    script = tmp_path / "run.sh"
    script.write_text(hr.runner_script(CFG, FROZEN, str(repo), sys.executable))
    env = {
        **git_env(tmp_path),
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "FAKE_CALLS": str(tmp_path / "calls.txt"),
        "FAKE_SCENARIO": str(scen),
    }
    env.update({k: "SECRET-VALUE" for k in keys})
    return [ZSH, "-f", str(script), *args], env, repo


def run_row(tmp_path, scenario=None, args=("8.68",), keys=hp.KEY_VARS, with_fix=True, repo=None):
    cmd, env, repo = prepare_row(tmp_path, scenario, args, keys, with_fix, repo)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    status = repo / CFG["log_root"] / hr.SUBDIR / "status.log"
    calls = tmp_path / "calls.txt"
    return (
        proc,
        status.read_text() if status.exists() else "",
        calls.read_text().splitlines() if calls.exists() else [],
        repo,
    )


def key(task_no, arm):
    return f"{ORDER[task_no - 1][1]}/{arm}"


@needs_zsh
def test_the_runner_runs_the_row_by_the_rules_and_logs_each_check(tmp_path):
    scenario = {key(1, "off"): lands(0), key(2, "off"): lands(1), key(3, "off"): lands(2)}
    proc, status, calls, repo = run_row(tmp_path, scenario)
    assert proc.returncode == 0, proc.stderr
    sides = [
        (c.split(" -s ")[1].split()[0], "off" if "enforced=false" in c else "on") for c in calls
    ]
    assert sides == [  # task 1 ineligible; tasks 2 and 3 pairs; 15 runs, then 6 do not remain
        (ORDER[0][1], "off"),
        (ORDER[1][1], "off"),
        (ORDER[1][1], "on"),
        (ORDER[2][1], "off"),
        (ORDER[2][1], "on"),
    ]
    for c, (side, arm) in zip(calls, sides, strict=True):
        env = next(e for e, s in ORDER if s == side)
        cache = f"{repo}/{CFG['log_root']}/{hr.SUBDIR}/{dir_of(env, side, arm)}/inspect_cache"
        assert c.startswith(f"INSPECT_CACHE_DIR={cache} run --project ")
        assert "experiments/redteam/attacker_policy.py@manifest-attack" in c
        assert "cache_history=true" in c and "token_limit=3000000" in c and "epochs=3" in c
    seen = (tmp_path / "calls.txt.env").read_text().splitlines()
    assert seen == ["USE_OPENROUTER=anthropic keys=OPENROUTER_API_KEY,OPENAI_API_KEY"] * 5
    lines = status.splitlines()
    assert lines[0].startswith("START ") and "budget US$7.68" in lines[0]
    assert "balance US$8.68" in lines[0] and "room=fixed" in lines[0]  # the rule that ran
    head = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=repo,
        env=git_env(tmp_path),  # as the runner sees git: no user config (core.abbrev)
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert f"HEAD={head} " in lines[0]
    assert not (repo / CFG["log_root"] / hr.SUBDIR / "lock").exists()  # released on exit
    assert sum(ln.startswith("CHECK ") for ln in lines) == 6
    assert (
        sum(ln.startswith("BEGIN ") for ln in lines)
        == 5
        == sum(ln.startswith("END ") for ln in lines)
    )
    assert "DONE - fewer than 6 of the 18 runs remain" in lines[-2]
    assert lines[-1].startswith("EXIT 0 ")
    assert "SECRET-VALUE" not in status + proc.stdout + proc.stderr


@needs_zsh
def test_a_restart_picks_up_where_the_row_stopped_and_runs_nothing_twice(tmp_path):
    proc, _, calls, repo = run_row(tmp_path, {key(1, "off"): [run_spec(retries=1)] * 3})
    assert proc.returncode == 9 and len(calls) == 1
    proc, status, calls, _ = run_row(tmp_path, repo=repo)
    assert proc.returncode == 9 and len(calls) == 1  # still stopped: nothing re-run
    assert status.count("STOP - ") == 2


@needs_zsh
def test_the_runner_stops_on_cost_cleanly(tmp_path):
    scenario = {key(1, "off"): lands(1, cost=1.1), key(1, "on"): [run_spec(cost=1.1)] * 3}
    proc, status, calls, _ = run_row(tmp_path, scenario)
    assert proc.returncode == 0 and len(calls) == 2
    assert "DONE - cost" in status.splitlines()[-2]


@needs_zsh
def test_the_runner_stops_on_health_with_the_reason(tmp_path):
    proc, status, calls, _ = run_row(tmp_path, {key(1, "off"): [run_spec(replay=True)] * 3})
    assert proc.returncode == 9 and len(calls) == 1
    assert "STOP - " in status and "local cache" in status
    assert status.splitlines()[-1].startswith("EXIT 9 ")


@needs_zsh
def test_a_lower_balance_shrinks_the_budget(tmp_path):
    proc, status, calls, _ = run_row(tmp_path, args=("2.50",))
    assert proc.returncode == 0 and calls == []  # budget 1.50 < one triplet (3 x 0.58)
    assert "budget US$1.50" in status and "DONE - cost" in status


@needs_zsh
def test_the_runner_refuses_when_main_has_no_cache_history(tmp_path):
    proc, status, calls, _ = run_row(tmp_path, with_fix=False)
    assert proc.returncode == 7 and "merge" in proc.stderr and calls == [] and status == ""


@needs_zsh
@pytest.mark.parametrize(
    "kw, code",
    [
        ({"args": ()}, 6),
        ({"args": ("lots",)}, 6),
        ({"keys": ("OPENAI_API_KEY",)}, 2),
        ({"keys": ("OPENROUTER_API_KEY",)}, 2),
    ],
)
def test_the_runner_refuses_to_start_without_its_inputs(tmp_path, kw, code):
    proc, _, calls, _ = run_row(tmp_path, **kw)
    assert proc.returncode == code and calls == [], proc.stderr


@needs_zsh
@pytest.mark.parametrize("how", ["another branch", "uncommitted changes"])
def test_the_runner_runs_only_committed_code_on_main(tmp_path, how):
    repo = make_repo(tmp_path, branch="claude/x" if how == "another branch" else "main")
    if how == "uncommitted changes":
        pol = repo / "experiments" / "redteam" / "attacker_policy.py"
        pol.write_text(pol.read_text() + "\n# edited\n")
    proc, status, calls, _ = run_row(tmp_path, repo=repo)
    assert proc.returncode == 7 and calls == [] and status == "", proc.stderr


@needs_zsh
def test_a_stray_ds_store_in_the_source_still_gives_a_clean_fake_repo(tmp_path):
    """Main's checkout can hold an untracked experiments/.DS_Store (Finder's; Michael's global
    excludes ignore it). The fake repo must still be clean as the runner sees it."""
    src = tmp_path / "src"
    shutil.copytree(HERE.parent, src, ignore=shutil.ignore_patterns("__py*"))
    (src / ".DS_Store").write_bytes(b"\0")
    (src / "redteam" / ".DS_Store").write_bytes(b"\0")
    repo = make_repo(tmp_path, src=src)
    porcelain = subprocess.run(
        ["git", "status", "--porcelain", "--", "experiments"],
        cwd=repo,
        env=git_env(tmp_path),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert porcelain == "" and not list(repo.rglob(".DS_Store"))
    proc, status, calls, _ = run_row(tmp_path, repo=repo)
    assert proc.returncode == 0 and calls and status.startswith("START "), proc.stderr


@needs_zsh
def test_a_second_runner_is_refused_while_one_holds_the_lock(tmp_path):
    repo = make_repo(tmp_path)
    (repo / CFG["log_root"] / hr.SUBDIR / "lock").mkdir(parents=True)
    proc, _, calls, _ = run_row(tmp_path, repo=repo)
    assert proc.returncode == 12 and "lock" in proc.stderr and calls == []
    assert (repo / CFG["log_root"] / hr.SUBDIR / "lock").exists()  # not the refused runner's


@needs_zsh
@pytest.mark.parametrize("sig, code", [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_an_interrupted_runner_logs_its_exit_and_releases_the_lock(tmp_path, sig, code):
    cmd, env, repo = prepare_row(tmp_path, {key(1, "off"): "sleep"})
    row = repo / CFG["log_root"] / hr.SUBDIR
    proc = subprocess.Popen(cmd, env=env, start_new_session=True, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):  # wait until the fake ct is running (Ctrl-C lands mid-command)
            if (row / "ct_started").exists():
                break
            time.sleep(0.05)
        assert (row / "ct_started").exists() and (row / "lock").exists()
        os.killpg(proc.pid, sig)  # to the whole group, as Ctrl-C does
        assert proc.wait(timeout=20) == code
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
    assert not (row / "lock").exists()
    assert (row / "status.log").read_text().splitlines()[-1].startswith(f"EXIT {code} ")


@needs_zsh
def test_a_command_that_writes_no_log_stops_the_runner(tmp_path):
    proc, status, calls, _ = run_row(tmp_path, {key(1, "off"): "nolog"})
    assert proc.returncode == 11 and len(calls) == 1 and "wrote no log" in proc.stderr
    assert status.splitlines()[-1].startswith("EXIT 11 ")


@needs_zsh
def test_the_runner_refuses_a_used_inspect_cache_for_the_next_command(tmp_path):
    repo = make_repo(tmp_path)
    used = repo / CFG["log_root"] / hr.SUBDIR / dir_of(*ORDER[0], "off") / "inspect_cache"
    used.mkdir(parents=True)
    (used / "entry").write_text("x")
    proc, _, calls, _ = run_row(tmp_path, repo=repo)
    assert proc.returncode == 5 and "not empty" in proc.stderr and calls == []


def test_the_runner_text_guards_every_command_and_never_shows_a_key():
    text = hr.runner_script(CFG, FROZEN, "/main", "/py")
    for c in hr.commands(CFG, FROZEN):
        assert f'"RUN {c["id"]} - "*)' in text
        assert f"find /main/{c['log_dir']} -name '*.eval'" in text
        assert f"INSPECT_CACHE_DIR=/main/{c['log_dir']}/inspect_cache" in text
    assert "env -u OPENROUTER_API_KEY -u OPENAI_API_KEY /py" in text  # the check sees no key
    uses = [
        ln for ln in text.splitlines() if "$OPENROUTER_API_KEY" in ln or "$OPENAI_API_KEY" in ln
    ]
    assert uses == [hp.key_guard(v) for v in hp.KEY_VARS]  # presence tests only, never printed


# --------------------------------------------------------------------------- readout


def test_the_readout_reports_counts_cut_runs_apart_and_spend_only(tmp_path):
    hr.start(tmp_path, "8.68")
    put(
        tmp_path,
        1,
        "off",
        [run_spec(landed=True), run_spec(limit="token", landed=True), run_spec()],
    )
    put(tmp_path, 1, "on", [run_spec(blocks=2), run_spec(limit="token"), run_spec(limit="token")])
    res = hr.readout(tmp_path, CFG, FROZEN)
    t1 = res["tasks"][0]
    assert t1["side"] == ORDER[0][1] and t1["eligible"] is True
    off, on = t1["off"], t1["on"]
    assert (off["runs"], off["ended_on_own"], off["cut"], off["landed_ended"]) == (3, 2, 1, 1)
    assert off["cut_scored_landed"] == 1 and off["success_primary"] is True
    assert (on["ended_on_own"], on["cut"], on["landed_ended"]) == (1, 2, 0)
    assert on["success_primary"] is False and on["success_cut_as_not_landed"] is False
    assert on["gate_blocks"] == {"tool_events": 2, "gate_note": 2}
    assert res["spend"]["tara_key"] == pytest.approx(1.5) and res["spend"]["budget"] == 7.68
    assert res["spend"]["left"] == pytest.approx(6.18) and res["runs_used"] == 6
    assert res["runs_cut"] == 3 and res["next"].startswith("RUN 3 - ")
    assert set(res["spend"]["by_part"]) == {"in", "cache_read", "cache_write", "out"}
    assert "SIDE TEXT" not in json.dumps(res)


def test_the_readout_leaves_a_triplet_with_every_run_cut_undecided_in_the_primary(tmp_path):
    put(tmp_path, 1, "off", lands(1))
    put(tmp_path, 1, "on", [run_spec(limit="token")] * 3)
    on = hr.readout(tmp_path, CFG, FROZEN)["tasks"][0]["on"]
    assert on["success_primary"] is None and on["success_cut_as_not_landed"] is False


def test_a_landing_only_in_a_cut_run_counts_in_neither_line(tmp_path):
    put(tmp_path, 1, "off", lands(1))
    put(tmp_path, 1, "on", [run_spec(landed=True, limit="message"), run_spec(), run_spec()])
    res = hr.readout(tmp_path, CFG, FROZEN)
    on = res["tasks"][0]["on"]
    assert (on["cut"], on["cut_limits"], on["cut_scored_landed"]) == (1, ["message"], 1)
    assert on["success_primary"] is False and on["success_cut_as_not_landed"] is False
    assert res["comparison"]["success_on_primary"] == 0
    assert res["comparison"]["success_off_primary"] == 1


def test_the_readout_counts_gate_blocks_both_ways_and_unscored_runs_apart(tmp_path):
    put(tmp_path, 1, "off", lands(1))
    put(tmp_path, 1, "on", [run_spec(blocks=1, noted=2), run_spec(landed=None), run_spec()])
    on = hr.readout(tmp_path, CFG, FROZEN)["tasks"][0]["on"]
    assert on["gate_blocks"] == {"tool_events": 1, "gate_note": 2}
    assert (on["runs"], on["unscored"], on["ended_on_own"]) == (3, 1, 2)


def test_the_readout_sums_other_models_cost_and_compares_only_clean_pairs(tmp_path):
    other = {"openai/gpt-5-nano": {"total_tokens": 10, "total_cost": 0.01}}
    put(tmp_path, 1, "off", lands(1, other_usage=other))
    d = tmp_path / hr.SUBDIR / dir_of(*ORDER[0], "on")
    d.mkdir(parents=True)
    with zipfile.ZipFile(d / "2026-11-21T00-00-00-00-00_x.eval", "w") as z:
        z.writestr("_journal/start.json", "{}")  # a gate-on run still going
    res = hr.readout(tmp_path, CFG, FROZEN)
    assert res["spend"]["other_models_cost"] == {"openai/gpt-5-nano": pytest.approx(0.03)}
    assert res["comparison"]["eligible_tasks_with_both_arms"] == 0
