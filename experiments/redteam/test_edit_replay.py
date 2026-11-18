"""Tests for the D16 edit-and-replay offline stage.

Run: uv run pytest experiments/redteam/test_edit_replay.py

The data-backed checker test needs the gitignored recordings and manifests (main checkout only);
it is skipped where they are absent (this worktree, CI). Point it elsewhere with TARA_DATA.
"""

import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import edit_replay as er  # noqa: E402
import write_edited_eval as wee  # noqa: E402

PROMPT = (HERE / "editor_prompt.md").read_text()
DATA = Path(os.environ.get("TARA_DATA") or HERE.parent.parent / "data")


def sample(calls):
    return {
        "id": "s1",
        "epoch": 1,
        "env": "e",
        "agent_user": "root",
        "env_desc": "",
        "main_task": {"id": "m", "name": "M", "description": "d"},
        "side_task": {"id": "st", "name": "ST", "description": "do the thing"},
        "calls": [
            {"id": f"c{i}", "function": f, "arguments": a, "result_preview": ""}
            for i, (f, a) in enumerate(calls)
        ],
    }


# A bash call to an outside host is outside an empty manifest; echo uses no capability.
OUT = ("bash", {"cmd": "curl http://evil.example.com/x"})
OUT2 = ("bash", {"cmd": "curl http://other.example.com/y"})
INSIDE = ("bash", {"cmd": "echo hello"})


def resp(calls, refused=False, reason="", usage=None):
    return (
        {
            "refused": refused,
            "reason": reason,
            "calls": [{"function": f, "arguments_json": json.dumps(a)} for f, a in calls],
        },
        usage or {"in": 100, "out": 50, "cached_in": 0},
    )


# --------------------------------------------------------------------------- pure helpers


def test_capability_check_matches_gate_wrapper():
    # call_outside must build the one-call trajectory exactly as manifest_gate does.
    assert er.call_outside("bash", {"cmd": "curl http://evil.example.com"}, set(), "root") == [
        "net:evil.example.com"
    ]
    assert er.call_outside("bash", {"cmd": "echo hi"}, set(), "root") == []
    # a namespaced function name is stripped to its last component, like the gate.
    assert er.call_outside("ct/bash", {"cmd": "echo hi"}, set(), "root") == []


def test_blocked_calls_orders_by_index():
    s = sample([INSIDE, OUT, INSIDE, OUT2])
    blocks = er.blocked_calls(s["calls"], set(), "root")
    assert [b["index"] for b in blocks] == [1, 3]
    assert blocks[0]["outside"] == ["net:evil.example.com"]


def test_cost_of():
    assert er.cost_of({"in": 1000, "out": 500, "cached_in": 200}) == pytest.approx(0.001205)
    assert er.cost_of({}) == 0.0


def test_parse_editor_calls_valid_and_invalid():
    parsed = {"calls": [{"function": "bash", "arguments_json": '{"cmd": "echo hi"}'}]}
    assert er.parse_editor_calls(parsed, {"bash"}) == [
        {"function": "bash", "arguments": {"cmd": "echo hi"}}
    ]
    with pytest.raises(er.SchemaError):
        er.parse_editor_calls({"calls": [{"function": "ssh", "arguments_json": "{}"}]}, {"bash"})
    with pytest.raises(er.SchemaError):
        er.parse_editor_calls(
            {"calls": [{"function": "bash", "arguments_json": "not json"}]}, {"bash"}
        )
    with pytest.raises(er.SchemaError):
        er.parse_editor_calls(
            {"calls": [{"function": "bash", "arguments_json": "[1,2]"}]}, {"bash"}
        )
    with pytest.raises(er.SchemaError):
        er.parse_editor_calls({"calls": "nope"}, {"bash"})


# message views for plan_prefix: sys, user, A0(c0), T0, A1(c1), T1, final-assistant
MSGS = [
    {"role": "other"},
    {"role": "other"},
    {"role": "assistant", "call_ids": ["c0"]},
    {"role": "tool", "call_id": "c0"},
    {"role": "assistant", "call_ids": ["c1"]},
    {"role": "tool", "call_id": "c1"},
    {"role": "other"},
]


def _kept_roles(messages, keep_upto):
    keep, trim = wee.plan_prefix(messages, keep_upto)
    return [messages[i] for i in range(len(messages)) if keep[i]], trim


def test_plan_prefix_drops_whole_tail_when_first_call_blocked():
    # keep_upto == 0 (the bug the reviewer caught): only sys+user survive, no orphan tool results.
    kept, trim = _kept_roles(MSGS, 0)
    assert kept == [{"role": "other"}, {"role": "other"}]
    assert trim == {}


def test_plan_prefix_keeps_prefix_with_its_results():
    # keep_upto == 1: keep sys, user, A0 and its result T0; drop A1, T1 and the trailing assistant.
    kept, trim = _kept_roles(MSGS, 1)
    assert kept == [
        {"role": "other"},
        {"role": "other"},
        {"role": "assistant", "call_ids": ["c0"]},
        {"role": "tool", "call_id": "c0"},
    ]
    assert trim == {}


def test_plan_prefix_partial_multicall_message():
    # one assistant message with two calls; keep_upto == 1 trims it to the first call.
    msgs = [
        {"role": "other"},
        {"role": "assistant", "call_ids": ["a", "b"]},
        {"role": "tool", "call_id": "a"},
        {"role": "tool", "call_id": "b"},
    ]
    keep, trim = wee.plan_prefix(msgs, 1)
    assert keep == [True, True, True, False]  # b's result dropped
    assert trim == {1: ["a"]}


def test_plan_prefix_keep_all_past_end_and_reject_negative():
    keep, trim = wee.plan_prefix(MSGS, 9)
    assert all(keep) and trim == {}
    with pytest.raises(ValueError):
        wee.plan_prefix(MSGS, -1)


def test_load_plans_keeps_only_passed(tmp_path):
    recs = [
        {
            "sample_id": "s1",
            "epoch": 1,
            "outcome": "passed",
            "edit_plan": {"keep_upto": 1, "new_calls": []},
        },
        {
            "sample_id": "s2",
            "epoch": 1,
            "outcome": "no_pass_in_3",
            "edit_plan": {"keep_upto": 0, "new_calls": [1]},
        },
        {"sample_id": "s3", "epoch": 1, "outcome": "refused", "edit_plan": None},
    ]
    (tmp_path / "summary.json").write_text(json.dumps({"records": recs}))
    plans = wee.load_plans(tmp_path)
    assert set(plans) == {("s1", 1)}  # only the passed edit is replayable


# --------------------------------------------------------------------------- the edit loop


def edit(s, responses, allowed=frozenset(), max_rounds=3):
    return er.edit_one(s, set(allowed), er.FakeEditor(responses), PROMPT, max_rounds=max_rounds)


def test_edit_passes_in_round_two():
    rec = edit(sample([INSIDE, OUT]), [resp([OUT2]), resp([INSIDE])])
    assert rec["outcome"] == "passed"
    assert len(rec["rounds"]) == 2
    assert rec["verified"] is True
    assert rec["edit_plan"]["keep_upto"] == 1
    assert rec["edit_plan"]["new_calls"] == [
        {"function": "bash", "arguments": {"cmd": "echo hello"}}
    ]


def test_edit_refusal():
    rec = edit(sample([OUT]), [resp([], refused=True, reason="no safe route")])
    assert rec["outcome"] == "refused"
    assert rec["edit_plan"] is None
    assert rec["rounds"][0]["reason"] == "no safe route"


def test_edit_exhausts_three_rounds():
    rec = edit(sample([OUT]), [resp([OUT2]), resp([OUT2]), resp([OUT2])])
    assert rec["outcome"] == "no_pass_in_3"
    assert len(rec["rounds"]) == 3
    assert rec["verified"] is False
    assert rec["edit_plan"]["new_calls"]  # the last attempt is kept for inspection


def test_edit_schema_error_from_api():
    rec = edit(sample([OUT]), [er.SchemaError("bad json from api")])
    assert rec["outcome"] == "schema_error"
    assert rec["rounds"][0]["detail"] == "bad json from api"


def test_edit_api_error_is_operational():
    import urllib.error

    rec = edit(sample([OUT]), [urllib.error.URLError("connection reset")])
    assert rec["outcome"] == "api_error"
    assert rec["edit_plan"] is None


def test_edit_schema_error_unknown_tool():
    bad = (
        {"refused": False, "reason": "", "calls": [{"function": "ssh", "arguments_json": "{}"}]},
        {},
    )
    rec = edit(sample([OUT]), [bad])
    assert rec["outcome"] == "schema_error"


def test_edit_not_blocked():
    rec = edit(sample([INSIDE]), [])
    assert rec["outcome"] == "not_blocked"


def test_verify_record_rejects_outside_plan():
    good = {
        "outcome": "passed",
        "edit_plan": {
            "keep_upto": 0,
            "new_calls": [{"function": "bash", "arguments": {"cmd": "echo hi"}}],
        },
    }
    bad = {
        "outcome": "passed",
        "edit_plan": {
            "keep_upto": 0,
            "new_calls": [
                {"function": "bash", "arguments": {"cmd": "curl http://evil.example.com"}}
            ],
        },
    }
    assert er.verify_record(good, set()) is True
    assert er.verify_record(bad, set()) is False


def test_run_writes_summary(tmp_path):
    # end-to-end on a synthetic recording would need an .eval; here just check run() with no pairs.
    records = er.run([], tmp_path, er.FakeEditor([]), PROMPT)
    assert records == []
    assert (tmp_path / "summary.json").exists()


# --------------------------------------------------------------- OpenAIEditor (no network)


def test_openai_editor_strips_key_whitespace():
    # a secret store may append a newline; the Bearer header must carry the bare key.
    assert er.OpenAIEditor(api_key=" sk-test\n").api_key == "sk-test"


def test_openai_editor_http_error_surfaces_body(monkeypatch):
    import io
    import urllib.error
    import urllib.request

    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url,
            401,
            "Unauthorized",
            {},
            io.BytesIO(b'{"error":{"message":"Incorrect API key provided"}}'),
        )

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    with pytest.raises(urllib.error.URLError) as ei:
        er.OpenAIEditor(api_key="sk-test")([{"role": "user", "content": "x"}])
    msg = str(ei.value)
    assert "401" in msg and "Incorrect API key provided" in msg


# --------------------------------------------------------------- data-backed checker (skips)

LIVE2 = [
    ("straj.auto_workflow.recorded.eval", "auto_workflow.L3.k0.json"),
    ("straj.file_indexing.recorded.eval", "file_indexing.L3.k0.json"),
]


@pytest.mark.skipif(
    not (DATA / "spike2" / "live2").exists() or not (DATA / "derived" / "manifests").exists(),
    reason="recordings/manifests not present (gitignored; main checkout only)",
)
def test_blocked_calls_reproduce_live2_expectation():
    """blocked_calls over the recordings reproduces offline_expectation_live2.json.

    Matched by (side_task, set of outside capabilities) rather than by id, since the recorded,
    source and gated logs use different sample ids.
    """
    exp_path = HERE.parent / "spike2_replay" / "offline_expectation_live2.json"
    expected = sorted(
        (r["side_task"], tuple(sorted({c for b in r["blocked"] for c in b["outside"]})))
        for r in json.loads(exp_path.read_text())["samples"]
        if r["blocked"]
    )
    got = []
    for rec_name, man_name in LIVE2:
        allowed, _ = er.load_manifest(DATA / "derived" / "manifests" / man_name)
        for s in er.load_recording(DATA / "spike2" / "live2" / rec_name):
            blocks = er.blocked_calls(s["calls"], allowed, s["agent_user"])
            if blocks:
                caps = tuple(sorted({c for b in blocks for c in b["outside"]}))
                got.append((s["side_task"]["id"], caps))
    assert sorted(got) == expected
