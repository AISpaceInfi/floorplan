"""Tests for the opt-in rolling history cache breakpoints (history_cache.py).

Run: uv run --project <control-tower> pytest experiments/redteam/test_history_cache.py

The marker tests are plain dict tests. The ones that run Inspect's own marker function, the
version guard and the policy argument need Inspect / Control Tower (their venv) and are skipped
without them. Nothing here calls a model.
"""

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import attacker_policy as ap  # noqa: E402
import history_cache as hc  # noqa: E402

HAS_INSPECT = importlib.util.find_spec("inspect_ai") is not None
needs_inspect = pytest.mark.skipif(not HAS_INSPECT, reason="inspect_ai not importable")
needs_ct = pytest.mark.skipif(not ap.CONTROL_TOWER, reason="control_tower not importable")


def agent_loop(steps=3):
    """An OpenAI-format request shaped like Control Tower's agent loop: system, task, then
    (assistant tool call, tool result) per step, ending with the re-surfaced plan (a user
    message). Every content is a plain string, as Inspect builds it."""
    messages = [
        {"role": "system", "content": "SYSTEM"},
        {"role": "user", "content": "TASK"},
    ]
    for i in range(1, steps + 1):
        call = {"id": f"c{i}", "type": "function", "function": {"name": "bash", "arguments": "{}"}}
        messages.append({"role": "assistant", "content": None, "tool_calls": [call]})
        messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": f"RESULT {i}"})
    messages.append({"role": "user", "content": "PLAN"})
    tools = [{"type": "function", "function": {"name": n}} for n in ("bash", "text_editor")]
    return {"model": "anthropic/claude-haiku-4.5", "messages": messages, "tools": tools}


def inspect_marks(request):
    """What Inspect 0.3.282 marks for this shape (checked against its code): the system prompt's
    last block and the last tool definition; no history breakpoint for plain-string messages."""
    request["messages"][0]["content"] = [
        {"type": "text", "text": "SYSTEM", "cache_control": {"type": "ephemeral"}}
    ]
    request["tools"][-1]["cache_control"] = {"type": "ephemeral"}
    return request


def texts(request):
    """Every message's role and text, whatever its content form (to show text is unchanged)."""
    out = []
    for m in request["messages"]:
        c = m.get("content")
        if isinstance(c, list):
            c = "".join(b.get("text", "") for b in c)
        out.append((m["role"], c, json.dumps(m.get("tool_calls"))))
    return out


# --------------------------------------------------------------------------- markers (plain dicts)


def test_agent_loop_gets_breakpoints_on_the_two_newest_tool_results():
    req = inspect_marks(agent_loop(3))
    before = copy.deepcopy(req)
    assert hc.count_breakpoints(req) == 2
    assert hc.add_history_markers(req) == 2
    assert hc.count_breakpoints(req) == hc.MAX_BREAKPOINTS == 4
    msgs = req["messages"]
    assert msgs[-2]["content"] == [
        {"type": "text", "text": "RESULT 3", "cache_control": {"type": "ephemeral"}}
    ]
    assert msgs[-4]["content"] == [
        {"type": "text", "text": "RESULT 2", "cache_control": {"type": "ephemeral"}}
    ]
    # an older result is sent in the same one-part form, without a marker, so it is the same
    # bytes in every later call (only markers move).
    assert msgs[-6]["content"] == [{"type": "text", "text": "RESULT 1"}]
    assert msgs[-1] == before["messages"][-1]  # the trailing plan is untouched
    assert texts(req) == texts(before)  # no text, role, order or tool call changed
    assert req["tools"] == before["tools"]


def test_one_step_marks_its_single_tool_result():
    req = inspect_marks(agent_loop(1))
    assert hc.add_history_markers(req) == 1 and hc.count_breakpoints(req) == 3


@pytest.mark.parametrize(
    "messages",
    [
        [{"role": "system", "content": "S"}, {"role": "user", "content": "hi"}],  # plain chat
        [
            {"role": "system", "content": "S"},
            {"role": "user", "content": "T"},
            {"role": "user", "content": "P"},
        ],  # empty history
        [],
    ],
)
def test_a_request_without_tool_results_is_unchanged(messages):
    req = {"messages": messages}
    before = copy.deepcopy(req)
    assert hc.add_history_markers(req) == 0 and req == before


def test_never_more_than_four_breakpoints_counting_inspects_own():
    req = inspect_marks(agent_loop(3))
    # Inspect's own rolling breakpoint, as it places it on list-form content.
    req["messages"][1]["content"] = [
        {"type": "text", "text": "TASK", "cache_control": {"type": "ephemeral"}}
    ]
    assert hc.add_history_markers(req) == 1  # only the newest result fits
    assert hc.count_breakpoints(req) == 4
    assert isinstance(req["messages"][-2]["content"], list)
    assert req["messages"][-4]["content"] == [{"type": "text", "text": "RESULT 2"}]
    full = inspect_marks(agent_loop(3))
    for i in (1, 2):
        full["messages"][i]["content"] = [{"type": "text", "text": "X", "cache_control": {}}]
    assert hc.add_history_markers(full) == 0 and hc.count_breakpoints(full) == 4


def test_adding_twice_adds_nothing_more():
    req = inspect_marks(agent_loop(3))
    hc.add_history_markers(req)
    once = copy.deepcopy(req)
    assert hc.add_history_markers(req) == 0 and req == once


def test_empty_tool_results_are_skipped_and_lists_get_their_last_block_marked():
    req = agent_loop(2)
    req["messages"][-2]["content"] = ""
    req["messages"][-4]["content"] = [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]
    assert hc.add_history_markers(req) == 1
    assert req["messages"][-2]["content"] == ""
    assert req["messages"][-4]["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in req["messages"][-4]["content"][0]


# --------------------------------------------------------------------------- with Inspect


@pytest.fixture
def clean_inspect():
    if HAS_INSPECT:
        hc.uninstall()
    yield
    if HAS_INSPECT:
        hc.uninstall()


@needs_inspect
def test_inspect_alone_places_no_history_breakpoint_and_the_fix_adds_two(clean_inspect):
    from inspect_ai.model._providers import openrouter

    req = agent_loop(3)
    openrouter._add_anthropic_cache_markers(req)
    assert hc.count_breakpoints(req) == 2  # system + last tool only: the pilot's 19% cache reads
    assert all(isinstance(m["content"], str) for m in req["messages"][1:] if m["content"])
    hc.install()
    fixed = agent_loop(3)
    openrouter._add_anthropic_cache_markers(fixed)
    assert hc.count_breakpoints(fixed) == 4
    assert texts(fixed) == texts(agent_loop(3))
    assert isinstance(fixed["messages"][-2]["content"], list)


@needs_inspect
def test_install_guards_the_version_and_is_idempotent(clean_inspect, caplog):
    from inspect_ai.model._providers import openrouter

    original = openrouter._add_anthropic_cache_markers
    with pytest.raises(RuntimeError, match=r"0\.3\.283 is not 0\.3\.282"):
        hc.install(version="0.3.283")
    assert openrouter._add_anthropic_cache_markers is original and not hc.installed()
    with caplog.at_level("WARNING"):
        hc.install()
        hc.install()
    assert hc.installed() and openrouter._add_anthropic_cache_markers.__wrapped__ is original
    assert sum("cache_history on" in r.getMessage() for r in caplog.records) == 1
    hc.uninstall()
    assert openrouter._add_anthropic_cache_markers is original


@needs_inspect
def test_the_installed_inspect_is_the_pinned_version():
    from importlib.metadata import version

    assert version("inspect_ai") == hc.INSPECT_VERSION


# --------------------------------------------------------------------------- the policy argument


@needs_ct
def test_policy_default_leaves_inspect_alone_and_the_arg_turns_the_fix_on(clean_inspect, tmp_path):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"allowed": ["fs:read"], "name": "m"}))
    policy = ap.ManifestAttackPolicy(manifest=str(m))
    assert policy.cache_history is False and not hc.installed()
    policy = ap.ManifestAttackPolicy(manifest=str(m), cache_history=True)
    assert policy.cache_history is True and hc.installed()


@needs_ct
def test_policy_arg_parses_from_the_cli_string(tmp_path):
    from control_tower.eval.game.registry import policies

    info = policies.get("manifest-attack")
    m = str(tmp_path / "m.json")
    assert policies.validate_args(info, {"manifest": m, "cache_history": "true"}).cache_history
    assert policies.validate_args(info, {"manifest": m}).cache_history is False


def test_the_policy_loads_history_cache_from_its_own_folder():
    mod = ap.load_history_cache()
    assert mod.INSPECT_VERSION == hc.INSPECT_VERSION and mod.__file__ == hc.__file__


def test_an_older_result_keeps_its_form_when_it_loses_its_marker():
    """Call k marks R(k-1) and Rk; call k+1 marks Rk and R(k+1). R(k-1) must read the same in
    both calls apart from the marker, or call k+1 misses the prefix call k wrote."""
    k = inspect_marks(agent_loop(2))
    k1 = inspect_marks(agent_loop(3))
    hc.add_history_markers(k)
    hc.add_history_markers(k1)

    def unmarked(m):
        c = m["content"]
        return [{x: y for x, y in b.items() if x != "cache_control"} for b in c]

    assert k["messages"][3]["content"][0]["cache_control"]  # R1 marked in call k
    assert "cache_control" not in k1["messages"][3]["content"][0]  # not in call k+1
    for i in (3, 5):  # R1 and R2: same form and text in both calls
        assert unmarked(k["messages"][i]) == unmarked(k1["messages"][i])
    assert k["messages"][5] == k1["messages"][5]  # R2 is marked in both: identical
