"""Tests for the live cache probe (cache_probe.py), offline: the requests it builds, its pass/fail
rule, and that it prints numbers only. No network; the transport is a stub.

Run: uv run pytest experiments/redteam/test_cache_probe.py
"""

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cache_probe as cp  # noqa: E402
import history_cache as hc  # noqa: E402


def test_calls_one_and_two_are_identical_and_call_three_grows_the_history_by_one_step():
    one, two, three = cp.build(2, "n0"), cp.build(2, "n0"), cp.build(3, "n0")
    assert one == two
    roles = ["system", "user", "assistant", "tool", "assistant", "tool"]
    assert [m["role"] for m in one["messages"]] == [*roles, "user"]
    assert [m["role"] for m in three["messages"]] == [*roles, "assistant", "tool", "user"]
    # call 3 is call 1's history plus a step: identical through the second tool result except
    # that the first result has lost its marker (its form and text stay the same), the live case.
    assert (
        three["messages"][:3] == one["messages"][:3]
        and three["messages"][4:6] == one["messages"][4:6]
    )
    r1_one, r1_three = one["messages"][3]["content"], three["messages"][3]["content"]
    assert "cache_control" in r1_one[0] and "cache_control" not in r1_three[0]
    assert [{k: v for k, v in b.items() if k != "cache_control"} for b in r1_one] == r1_three


def test_the_markers_follow_inspect_plus_the_fix_and_stay_within_four():
    for req, marked in ((cp.build(2, "n0"), {3, 5}), (cp.build(3, "n0"), {5, 7})):
        assert hc.count_breakpoints(req) == 4
        for i, m in enumerate(req["messages"]):
            c = m["content"]
            is_marked = isinstance(c, list) and "cache_control" in c[-1]
            assert is_marked == (i in marked or i == 0), i
        assert req["tools"][-1]["cache_control"] == {"type": "ephemeral"}


def test_only_the_first_tool_result_holds_the_check_word_and_is_long_enough_to_cache():
    req = cp.build(3, "n0")
    (part,) = req["messages"][3]["content"]
    assert part["type"] == "text" and part["text"].endswith(f"The check word is {cp.CHECK_WORD}.")
    assert len(part["text"]) / 4 > 1.5 * cp.MIN_CACHED  # ~4 characters per token, with margin
    for i in (5, 7):
        assert cp.CHECK_WORD not in req["messages"][i]["content"][0]["text"]


def test_the_request_pins_anthropic_and_names_nothing_but_the_model():
    req = cp.build(2, "n0")
    assert req["model"] == "anthropic/claude-haiku-4.5"
    assert req["provider"] == {
        "order": ["Anthropic"],
        "allow_fallbacks": False,
        "data_collection": "deny",
    }
    assert req["max_tokens"] == 32


def _reply(read, write, word=True, cost=0.01):
    return {
        "choices": [
            {"message": {"content": cp.CHECK_WORD if word else "OK"}, "finish_reason": "stop"}
        ],
        "usage": {
            "prompt_tokens": 9000,
            "completion_tokens": 3,
            "cost": cost,
            "prompt_tokens_details": {"cached_tokens": read, "cache_write_tokens": write},
        },
    }


def _fake(replies):
    sent = []

    def send(request):
        sent.append(request)
        return replies[len(sent) - 1]

    return send, sent


def test_a_working_cache_passes():
    send, sent = _fake([_reply(0, 8600), _reply(8600, 0), _reply(8600, 1200)])
    res = cp.run(send)
    assert res["pass"] is True and len(sent) == 3
    assert res["total_cost"] == pytest.approx(0.03)
    assert res["calls"][2] == {
        "prompt_tokens": 9000,
        "cached_tokens": 8600,
        "cache_write_tokens": 1200,
        "completion_tokens": 3,
        "cost": 0.01,
        "finish_reason": "stop",
        "reply_has_check_word": True,
    }


def test_each_run_has_a_prefix_of_its_own_so_a_rerun_is_a_fresh_test():
    a, b = cp.build(2, "aaaa"), cp.build(2, "bbbb")
    assert a["messages"][0] != b["messages"][0] and a["messages"][1:] == b["messages"][1:]
    seen = []
    send, _ = _fake([_reply(0, 8600), _reply(8600, 0), _reply(8600, 1200)] * 2)

    def spy(request):
        seen.append(request["messages"][0]["content"][0]["text"])
        return send(request)

    cp.run(spy)
    cp.run(spy)
    assert len(set(seen[:3])) == 1 and len(set(seen[3:])) == 1 and seen[0] != seen[3]


def test_a_cache_read_on_call_one_does_not_pass_as_a_write():
    send, _ = _fake([_reply(8600, 0), _reply(8600, 0), _reply(8600, 1200)])
    res = cp.run(send)
    assert res["pass"] is False and res["checks"]["call 1 writes the prefix"] is False


def test_the_reply_is_text_without_a_further_tool_call():
    req = cp.build(2, "n0")
    assert req["tool_choice"] == "none" and req["max_tokens"] >= 32
    assert "Do not call a tool" in req["messages"][-1]["content"]


@pytest.mark.parametrize(
    "replies, failed",
    [
        ([_reply(0, 0), _reply(0, 0), _reply(0, 0)], "call 1 writes"),
        ([_reply(0, 8600), _reply(0, 0), _reply(8600, 1200)], "call 2 reads"),
        ([_reply(0, 8600), _reply(8600, 0), _reply(1000, 9000)], "call 3 reads"),
        ([_reply(0, 8600), _reply(8600, 0), _reply(8600, 0)], "call 3 writes"),
        ([_reply(0, 8600), _reply(8600, 0, word=False), _reply(8600, 1200)], "check word"),
    ],
)
def test_each_failure_is_named(replies, failed):
    send, _ = _fake(replies)
    res = cp.run(send)
    assert res["pass"] is False
    assert any(failed in k for k, ok in res["checks"].items() if not ok)


def test_main_needs_the_key_and_prints_numbers_only(monkeypatch, capsys):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="OPENROUTER_API_KEY not set"):
        cp.main()
    monkeypatch.setenv("OPENROUTER_API_KEY", "KEY-VALUE\n")
    seen = []

    def fake_post(request, api_key, timeout=60):
        seen.append(api_key)
        n = len(seen)
        return [_reply(0, 8600), _reply(8600, 0), _reply(8600, 1200)][n - 1]

    monkeypatch.setattr(cp, "post", fake_post)
    with pytest.raises(SystemExit) as e:
        cp.main()
    assert e.value.code == 0 and seen == ["KEY-VALUE"] * 3
    out = capsys.readouterr().out
    assert json.loads(out)["pass"] is True
    assert "KEY-VALUE" not in out and "maintenance step" not in out
