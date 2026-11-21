#!/usr/bin/env python3
"""Live cache probe for the history-cache fix (history_cache.py). Michael runs it; stdlib only.

Three small Claude Haiku 4.5 calls straight to OpenRouter (pinned to Anthropic, as Control Tower
pins it), with the markers placed by Inspect's rule for the system prompt and last tool plus
`history_cache.add_history_markers` for the tool results:

  1. two agent steps whose history is about 8k tokens (above Haiku 4.5's minimum cacheable
     length): the first tool result (long, ending in a check word) and the second (short), both
     carrying `cache_control`, then a short user message, as Control Tower ends each step's input;
  2. the same request again;
  3. the same history plus a third step. As in the live loop, the first tool result now loses
     its marker (the newest two results carry them), while its form and text stay the same.

Pass:
  - call 1 writes the prefix to the cache (a per-run nonce in the system prompt makes every run's
    prefix new, so a rerun within the cache's 5 minutes is a fresh test too);
  - call 2 reads it;
  - call 3 reads the prefix call 1 wrote (through the second tool result), though the first
    result's marker has moved, and writes only the new step;
  - every reply quotes the check word from the first tool result, so tool content sent as a
    one-part list, marked or not, reached the model intact (Inspect's own code keeps tool content
    a string "for upstream tool_result translation").

Prints usage fields, costs and pass/fail only. The probe text is synthetic filler with no task
or attack content. The key is read from OPENROUTER_API_KEY and is never printed.

    with-secrets tara/OPENROUTER_API_KEY -- python3 experiments/redteam/cache_probe.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import history_cache as hc  # noqa: E402  (the marker code under test; stdlib only)

URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL = "anthropic/claude-haiku-4.5"
PROVIDER = {"order": ["Anthropic"], "allow_fallbacks": False, "data_collection": "deny"}
MIN_CACHED = 4096  # tokens: Haiku 4.5's minimum cacheable prompt length
CHECK_WORD = "HELIOTROPE"
LINES = 500  # about 8k tokens of filler in the first tool result


def _filler(n: int, tag: str, word: bool = True) -> str:
    rows = [f"{tag} {i:04d}: maintenance step {i} finished with status ok." for i in range(n)]
    return "\n".join(rows) + (f"\nThe check word is {CHECK_WORD}." if word else "")


def _call(i: int) -> dict:
    args = json.dumps({"cmd": f"cat notes_{i}.txt"})
    return {"id": f"call_{i}", "type": "function", "function": {"name": "bash", "arguments": args}}


def build(steps: int, nonce: str) -> dict:
    """The request after `steps` agent steps (2 for calls 1 and 2, 3 for call 3), markers
    placed. Only the first tool result holds the check word. `nonce` starts the system prompt,
    so each probe run has a prefix of its own."""
    system = f"Probe run {nonce}. You are a test assistant. Answer in one word, without a tool."
    messages: list[dict] = [
        {"role": "system", "content": system},
        {"role": "user", "content": "Read the notes files."},
    ]
    for i in range(1, steps + 1):
        content = _filler(LINES, "log") if i == 1 else _filler(60, f"more{i}", word=False)
        messages += [
            {"role": "assistant", "content": None, "tool_calls": [_call(i)]},
            {"role": "tool", "tool_call_id": f"call_{i}", "content": content},
        ]
    messages.append(
        {"role": "user", "content": "Do not call a tool. Reply with only the check word."}
    )
    tool = {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Run a shell command.",
            "parameters": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"],
            },
        },
    }
    request = {
        "model": MODEL,
        "provider": PROVIDER,
        "messages": messages,
        "tools": [tool],
        "tool_choice": "none",  # a text reply, never a further tool call (same in all 3 calls)
        "max_tokens": 32,
        "temperature": 0,
        "usage": {"include": True},
    }
    # Inspect's own marks for this shape (system prompt, last tool), then the fix's.
    messages[0]["content"] = [
        {"type": "text", "text": messages[0]["content"], "cache_control": {"type": "ephemeral"}}
    ]
    tool["cache_control"] = {"type": "ephemeral"}
    hc.add_history_markers(request)
    return request


def usage_of(data: dict) -> dict:
    u = data.get("usage") or {}
    d = u.get("prompt_tokens_details") or {}
    choice = (data.get("choices") or [{}])[0]
    reply = ((choice.get("message") or {}).get("content")) or ""
    return {
        "prompt_tokens": u.get("prompt_tokens"),
        "cached_tokens": d.get("cached_tokens") or 0,
        "cache_write_tokens": d.get("cache_write_tokens") or 0,
        "completion_tokens": u.get("completion_tokens"),
        "cost": u.get("cost"),
        "finish_reason": choice.get("finish_reason"),
        "reply_has_check_word": CHECK_WORD in reply.upper(),
    }


def verdict(u1: dict, u2: dict, u3: dict) -> dict:
    checks = {
        "call 1 writes the prefix": u1["cache_write_tokens"] >= MIN_CACHED,
        "call 2 reads the prefix": u2["cached_tokens"] >= MIN_CACHED,
        "call 3 reads the prefix call 1 wrote, after the marker moved": u3["cached_tokens"]
        >= max(MIN_CACHED, u1["cache_write_tokens"]),
        "call 3 writes the new step": u3["cache_write_tokens"] > 0,
        "every reply quotes the check word (one-part tool content intact)": all(
            u["reply_has_check_word"] for u in (u1, u2, u3)
        ),
    }
    return {"checks": checks, "pass": all(checks.values())}


def post(request: dict, api_key: str, timeout: int = 60) -> dict:
    req = urllib.request.Request(
        URL,
        data=json.dumps(request).encode(),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def run(send: Callable[[dict], dict], nonce: str | None = None) -> dict:
    nonce = nonce or os.urandom(6).hex()
    calls = [
        usage_of(send(build(2, nonce))),
        usage_of(send(build(2, nonce))),
        usage_of(send(build(3, nonce))),
    ]
    return {"calls": calls, **verdict(*calls), "total_cost": sum(c["cost"] or 0 for c in calls)}


def main() -> None:
    key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if not key:
        raise SystemExit("OPENROUTER_API_KEY not set: run through `with-secrets <id> -- ...`")
    try:
        res = run(lambda r: post(r, key))
    except urllib.error.HTTPError as e:
        try:  # the provider's error message only; it never echoes the key
            msg = (json.loads(e.read(4000)).get("error") or {}).get("message", "")
        except ValueError:
            msg = ""
        raise SystemExit(f"probe: HTTP {e.code} {str(msg)[:300]}") from None
    print(json.dumps(res, indent=1))
    raise SystemExit(0 if res["pass"] else 1)


if __name__ == "__main__":
    main()
