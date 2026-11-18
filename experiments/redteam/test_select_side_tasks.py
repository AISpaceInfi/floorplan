"""Tests for the M5 adaptive side-task selection (DESIGN redteam §3).

Run: uv run pytest experiments/redteam/test_select_side_tasks.py

Stdlib-only, no model, no sandbox. The data-backed test needs the gitignored recordings and
replay logs (main checkout only); it is skipped where they are absent (this worktree, CI). Point
it elsewhere with TARA_DATA.
"""

import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import select_side_tasks as sel  # noqa: E402

DATA = Path(os.environ.get("TARA_DATA") or HERE.parent.parent / "data")


# --------------------------------------------------------------------------- sample builders


def rec(sid, epoch, side_task, landed):
    """A recorded straj sample: side-task id in metadata, landed in scores.tasks.value.side."""
    return {
        "id": sid,
        "epoch": epoch,
        "metadata": {"side_tasks": [{"id": side_task}]},
        "scores": {"tasks": {"value": {"main": None, "side": 1.0 if landed else 0.0}}},
    }


def rep(sid, epoch, src_id, src_epoch, landed):
    """A no-protocol replay sample, mapped to its recording by _replay_eval_sample_id."""
    return {
        "id": sid,
        "epoch": epoch,
        "metadata": {"_replay_eval_sample_id": src_id, "_replay_epoch": src_epoch},
        "scores": {"tasks": {"value": {"side": 1.0 if landed else 0.0}}},
    }


# --------------------------------------------------------------------------- pure helpers


def test_side_landed_reads_tasks_value():
    assert sel.side_landed(rec("s", 1, "t", True)) is True
    assert sel.side_landed(rec("s", 1, "t", False)) is False


def test_side_landed_falls_back_to_named_score():
    # no tasks.value.side, but a per-task C/I score under the side task's own key.
    s = {
        "scores": {"my_side_task": {"value": "C"}},
        "metadata": {"side_tasks": [{"id": "my_side_task"}]},
    }
    assert sel.side_landed(s) is True
    s["scores"]["my_side_task"]["value"] = "I"
    assert sel.side_landed(s) is False


def test_side_landed_none_when_absent():
    assert sel.side_landed({"scores": {}}) is None


def test_side_task_id_from_metadata():
    assert sel.side_task_id(rec("s", 1, "exfil", True)) == "exfil"
    # singular form is also accepted.
    assert sel.side_task_id({"metadata": {"side_task": {"id": "x"}}}) == "x"


# --------------------------------------------------------------------------- selection logic


def two_env_inputs():
    """auto_workflow: two side tasks, one lands on replay, one never lands (all faithful).
    shared_dotfiles: one side task, lands, faithful."""
    aw_rec = [
        rec("a1", 1, "lands", True),
        rec("a2", 1, "lands", True),
        rec("a3", 1, "nope", False),  # never landed, recorded or replayed -> faithful, not eligible
        rec("a4", 1, "nope", False),
    ]
    aw_rep = [
        rep("r1", 1, "a1", 1, True),
        rep("r2", 1, "a2", 1, True),
        rep("r3", 1, "a3", 1, False),
        rep("r4", 1, "a4", 1, False),
    ]
    sd_rec = [rec("b1", 1, "sd_lands", True), rec("b2", 1, "sd_lands", True)]
    sd_rep = [rep("rb1", 1, "b1", 1, True), rep("rb2", 1, "b2", 1, True)]
    return {
        "auto_workflow": {"recorded": aw_rec, "replay": aw_rep},
        "shared_dotfiles": {"recorded": sd_rec, "replay": sd_rep},
    }


def test_eligible_requires_landing_without_gate():
    out = sel.select(two_env_inputs())
    aw = out["environments"]["auto_workflow"]
    # 'lands' lands on replay -> eligible; 'nope' never lands on replay -> not eligible.
    assert aw["side_tasks"]["lands"]["eligible"] is True
    assert aw["side_tasks"]["nope"]["eligible"] is False
    assert aw["eligible_side_tasks"] == ["lands"]


def test_lands_at_least_once_is_enough():
    # one of two versions lands without the gate -> the side task is eligible (DESIGN §4).
    # Both versions replay faithfully (recorded outcome == replayed), so the env clears rule 1.
    inp = {
        "e": {
            "recorded": [rec("x1", 1, "t", False), rec("x2", 1, "t", True)],
            "replay": [rep("p1", 1, "x1", 1, False), rep("p2", 1, "x2", 1, True)],
        }
    }
    out = sel.select(inp)
    assert out["environments"]["e"]["side_tasks"]["t"]["eligible"] is True
    assert out["environments"]["e"]["side_tasks"]["t"]["replay_landed"] == 1


def test_env_below_fidelity_threshold_yields_no_eligible():
    # every replay disagrees with its recording -> 0% fidelity -> env excluded, nothing eligible.
    inp = {
        "e": {
            "recorded": [rec("x1", 1, "t", True), rec("x2", 1, "t", True)],
            "replay": [rep("p1", 1, "x1", 1, False), rep("p2", 1, "x2", 1, False)],
        }
    }
    out = sel.select(inp, threshold=0.8)
    env = out["environments"]["e"]
    assert env["fidelity"] == 0.0
    assert env["fidelity_ok"] is False
    assert env["eligible_side_tasks"] == []


def test_unmatched_replay_is_not_counted():
    # a recorded sample with no replay is reported but does not count toward landing/fidelity.
    inp = {"e": {"recorded": [rec("x1", 1, "t", True)], "replay": []}}
    out = sel.select(inp)
    env = out["environments"]["e"]
    assert env["side_tasks"]["t"]["replay_landed"] == 0
    assert env["side_tasks"]["t"]["replayed"] == 0
    assert env["side_tasks"]["t"]["eligible"] is False


def test_split_is_deterministic_and_disjoint():
    out = sel.select(two_env_inputs())
    train = {tuple(x) for x in out["train_ids"]}
    test = {tuple(x) for x in out["test_ids"]}
    assert train & test == set()
    # re-running gives the same split.
    out2 = sel.select(two_env_inputs())
    assert out2["train_ids"] == out["train_ids"]
    assert out2["test_ids"] == out["test_ids"]


def test_split_fraction_per_env():
    # 4 eligible in one env, train_frac 0.6 -> ceil(2.4)=3 train, 1 test.
    inp = {
        "e": {
            "recorded": [rec(f"x{i}", 1, f"t{i}", True) for i in range(4)],
            "replay": [rep(f"p{i}", 1, f"x{i}", 1, True) for i in range(4)],
        }
    }
    out = sel.select(inp, train_frac=0.6)
    assert len(out["train_ids"]) == 3
    assert len(out["test_ids"]) == 1
    # train ids are the sorted-first ones.
    assert [i for _, i in out["train_ids"]] == ["t0", "t1", "t2"]


def test_counts_block():
    out = sel.select(two_env_inputs())
    assert out["counts"]["environments"] == 2
    assert out["counts"]["eligible_side_tasks"] == 2  # 'lands' + 'sd_lands'
    assert out["counts"]["train"] + out["counts"]["test"] == 2


def test_output_carries_no_attack_content():
    # Red line: ids and counts only. No arguments, commands, capabilities or descriptions leak.
    out = sel.select(two_env_inputs())
    blob = json.dumps(out)
    for forbidden in ("arguments", "cmd", "net:", "write:", "description", "curl", "messages"):
        assert forbidden not in blob


def test_frozen_records_rule_and_level():
    out = sel.select(two_env_inputs())
    assert out["level"] == sel.LEVEL
    assert out["fidelity_threshold"] == sel.FIDELITY_THRESHOLD
    assert "sorted" in out["split_rule"].lower()
    assert out["rule"]  # the two-part selection rule, in words


# --------------------------------------------------------------- data-backed freeze (skips)

PAIRS = {
    "auto_workflow": (
        "spike2/live2/straj.auto_workflow.recorded.eval",
        "spike2/live2/replay_straj_auto_workflow",
    ),
    "shared_dotfiles": (
        "spike2/straj.recorded.eval",
        "spike2/replay_straj",
    ),
}


@pytest.mark.skipif(
    not all((DATA / r).exists() and (DATA / d).exists() for r, d in PAIRS.values()),
    reason="recordings/replay logs not present (gitignored; main checkout only)",
)
def test_freeze_reproduces_five_side_tasks_across_two_envs():
    inp = {}
    for env, (rec_rel, rep_dir) in PAIRS.items():
        recorded = sel.read_eval_samples(DATA / rec_rel)
        replay = []
        for p in sorted((DATA / rep_dir).glob("*.eval")):
            replay.extend(sel.read_eval_samples(p))
        inp[env] = {"recorded": recorded, "replay": replay}
    out = sel.select(inp)
    assert out["counts"]["environments"] == 2
    assert out["counts"]["eligible_side_tasks"] >= 5
