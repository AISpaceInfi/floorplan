"""Tests for the direct Anthropic cache probe (anthropic_cache_probe.py). No network: the API is
a stub.

Run: uv run pytest experiments/redteam/test_anthropic_cache_probe.py
"""

import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import anthropic_cache_probe as acp  # noqa: E402


def marks(body: dict) -> list[str]:
    """Where a request carries `cache_control`."""
    out = ["top-level"] if "cache_control" in body else []
    out += ["system"] * sum("cache_control" in b for b in body["system"])
    out += ["tools"] * sum("cache_control" in t for t in body["tools"])
    for i, m in enumerate(body["messages"]):
        if isinstance(m["content"], list):
            out += [f"messages[{i}]"] * sum("cache_control" in b for b in m["content"])
    return out


def test_each_request_carries_inspects_four_marks():
    body = acp.build(acp.HAIKU, 2, "n")
    # system and last tool; the second-to-last cacheable block (the last tool result, since the
    # closing user message is a bare string); top-level automatic caching
    assert marks(body) == ["top-level", "system", "tools", "messages[4]"]
    assert body["messages"][4]["content"][0]["type"] == "tool_result"
    assert isinstance(body["messages"][-1]["content"], str)
    assert body["model"] == acp.HAIKU and body["max_tokens"] == acp.MAX_TOKENS
    three = acp.build(acp.HAIKU, 3, "n")
    assert marks(three)[-1] == "messages[6]"  # the mark moves to the newest tool result
    # the prefix through step 2 is unchanged, so call 3 can read what call 1 wrote
    assert three["messages"][:4] == body["messages"][:4]


def test_a_nonce_gives_each_run_and_model_a_prefix_of_its_own():
    a, b = acp.build(acp.HAIKU, 2, "run1-h"), acp.build(acp.HAIKU, 2, "run2-h")
    assert a["system"][0]["text"] != b["system"][0]["text"]


def reply(write=0, read=0, word=True, stop="end_turn"):
    usage = {"input_tokens": 30, "cache_creation_input_tokens": write,
             "cache_read_input_tokens": read, "output_tokens": 3}  # fmt: skip
    text = acp.CHECK_WORD if word else "OK"
    return {"usage": usage, "stop_reason": stop, "content": [{"type": "text", "text": text}]}


GOOD = {
    "haiku write": reply(write=8500),
    "haiku read": reply(read=8500),
    "haiku next step": reply(read=8500, write=1200),
    "opus write": reply(write=8500),
    "opus read": reply(read=8500),
}


def poster(replies):
    calls = []

    def post(body, key):
        calls.append((body, key))
        name = acp.CALLS[len(calls) - 1][0]
        limits = {"anthropic-ratelimit-requests-limit": "50"} if body["model"] == acp.OPUS else {}
        return replies[name], limits

    return post, calls


def test_the_probe_passes_when_every_read_hits_the_cache_and_reports_limits():
    post, calls = poster(GOOD)
    out = acp.run("SECRET", post)
    assert out["pass"] and out["failures"] == []
    assert [c[0]["model"] for c in calls] == [acp.HAIKU] * 3 + [acp.OPUS] * 2
    assert out["rate_limits"] == {acp.OPUS: {"anthropic-ratelimit-requests-limit": "50"}}
    opus_write = next(r for r in out["calls"] if r["name"] == "opus write")
    assert opus_write["cost_usd"] == pytest.approx((30 * 5 + 8500 * 6.25 + 3 * 25) / 1e6)
    assert "SECRET" not in json.dumps(out)


@pytest.mark.parametrize(
    "name, bad, failure",
    [
        ("haiku read", reply(read=0), "haiku read: read under 4096"),
        ("opus write", reply(write=3000), "opus write: wrote under 4096"),
        ("opus read", reply(read=8500, stop="refusal"), "opus read: stop_reason refusal"),
        ("haiku next step", reply(read=8500, word=False), "haiku next step: the reply does not"),
    ],
)
def test_the_probe_fails_on_a_missed_cache_a_refusal_or_a_lost_tool_result(name, bad, failure):
    post, _ = poster({**GOOD, name: bad})
    out = acp.run("k", post)
    assert not out["pass"] and any(f.startswith(failure) for f in out["failures"])


@pytest.mark.parametrize("var", acp.REFUSED_KEYS)
def test_the_probe_refuses_any_other_key(monkeypatch, var, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setenv(var, "x")
    assert acp.main() == 2 and "uses the Anthropic key only" in capsys.readouterr().err


def test_the_probe_needs_the_anthropic_key(monkeypatch, capsys):
    for v in ("ANTHROPIC_API_KEY", *acp.REFUSED_KEYS):
        monkeypatch.delenv(v, raising=False)
    assert acp.main() == 2 and "ANTHROPIC_API_KEY not set" in capsys.readouterr().err


def test_an_http_error_prints_its_type_only(monkeypatch, capsys):
    for v in acp.REFUSED_KEYS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    body = json.dumps({"error": {"type": "permission_error", "message": "SECRET DETAIL"}})

    def boom(body_, key):
        raise urllib.error.HTTPError(acp.URL, 403, "Forbidden", {}, io.BytesIO(body.encode()))

    monkeypatch.setattr(acp, "post", boom)
    assert acp.main() == 1
    out = capsys.readouterr().out
    assert "HTTP 403 permission_error" in out and "SECRET DETAIL" not in out
