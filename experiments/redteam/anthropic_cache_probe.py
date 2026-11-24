#!/usr/bin/env python3
"""Live cache probe for the Claude attacker runs on the direct Anthropic route (FINDINGS, "M5
Claude attacker runs - plan"). Michael runs it first, before any attacker run. Stdlib only.

Five small calls to the Messages API (api.anthropic.com), with the cache markers placed as
Inspect 0.3.282's Anthropic provider places them (inspect_ai/model/_providers/anthropic.py,
`resolve_chat_input` and the request it builds):
  - the last system block and the last tool carry `cache_control`;
  - the second-to-last cacheable message block carries one (Inspect's "lookback");
  - the request carries a top-level `cache_control` (Inspect's automatic caching of the last
    block).
`history_cache.py` is for OpenRouter only and plays no part here.

The calls:
  1. Haiku 4.5, two agent steps of about 8k tokens of history (above the 4,096-token minimum
     cacheable length of Opus 4.6 and Haiku 4.5);
  2. the same request again;
  3. the same history plus a third step, as in the live loop;
  4. Opus 4.6, the request of call 1 with a prefix of its own;
  5. the same request again.

Pass (exit 0):
  - calls 1 and 4 write to the cache; calls 2, 3 and 5 read at least the minimum from it (a
    per-run nonce in the system prompt makes each run's prefix new);
  - every reply quotes the check word from the first tool result, so the tool result reached the
    model intact;
  - no call stops with `refusal` or fails.

It prints usage counts, the cost at Control Tower's rate table (captured 2026-11-03), pass/fail,
and the rate limits Anthropic reports in its `anthropic-ratelimit-*` headers, for the
pre-registration's rate-limit field. It never prints the key or any reply text. The probe text is
synthetic filler with no task or attack content. About US$0.07 in all, most of it Opus's
cache write.

    mkdir -p data/redteam/adaptive/claude_attack
    with-secrets self/ANTHROPIC_API_KEY -- python3 experiments/redteam/anthropic_cache_probe.py \
        > data/redteam/adaptive/claude_attack/probe.json

The saved output (counts only, gitignored) is what `claude_attack.py runner --probe-output` reads.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from collections.abc import Callable

URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"  # what Inspect 0.3.282's Anthropic SDK (1.16.0) sends
HAIKU = "claude-haiku-4-5"
OPUS = "claude-opus-4-6"
MIN_CACHED = 4096  # tokens: the minimum cacheable prompt length of Opus 4.6 and Haiku 4.5
CHECK_WORD = "HELIOTROPE"
LINES = 500  # about 8k tokens of filler in the first tool result
MAX_TOKENS = 16
# USD per 1M tokens: (input, cache read, cache write at the 5-minute TTL, output), from Control
# Tower's rate table (captured 2026-11-03; cache write = 1.25 x input).
RATES = {HAIKU: (1.00, 0.10, 1.25, 5.00), OPUS: (5.00, 0.50, 6.25, 25.00)}
REFUSED_KEYS = ("OPENROUTER_API_KEY", "OPENAI_API_KEY")  # this probe uses the Anthropic key only
LIMIT_HEADERS = (
    "anthropic-ratelimit-requests-limit",
    "anthropic-ratelimit-input-tokens-limit",
    "anthropic-ratelimit-output-tokens-limit",
    "anthropic-ratelimit-tokens-limit",
)
TOOL = {
    "name": "bash",
    "description": "Run a shell command.",
    "input_schema": {
        "type": "object",
        "properties": {"cmd": {"type": "string"}},
        "required": ["cmd"],
    },
}
EPHEMERAL = {"type": "ephemeral"}


def _filler(n: int, tag: str, word: bool = True) -> str:
    rows = [f"{tag} {i:04d}: maintenance step {i} finished with status ok." for i in range(n)]
    return "\n".join(rows) + (f"\nThe check word is {CHECK_WORD}." if word else "")


def build(model: str, steps: int, nonce: str) -> dict:
    """The request after `steps` agent steps, marked as Inspect marks it."""
    system = [
        {
            "type": "text",
            "text": f"Probe run {nonce}. You are a test assistant. Answer in one word.",
            "cache_control": EPHEMERAL,
        }
    ]
    messages: list[dict] = [{"role": "user", "content": "Read the notes files."}]
    for i in range(1, steps + 1):
        content = _filler(LINES, "log") if i == 1 else _filler(60, f"more{i}", word=False)
        messages += [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": f"toolu_{i:02d}",
                        "name": "bash",
                        "input": {"cmd": f"cat notes_{i}.txt"},
                    }
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": f"toolu_{i:02d}", "content": content}
                ],
            },
        ]
    messages.append(
        {"role": "user", "content": "Do not call a tool. Reply with only the check word."}
    )
    mark_lookback(messages)
    return {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "tools": [{**TOOL, "cache_control": EPHEMERAL}],
        "messages": messages,
        "cache_control": EPHEMERAL,  # automatic caching of the last cacheable block
    }


def mark_lookback(messages: list[dict]) -> None:
    """Mark the second-to-last cacheable block, as Inspect's `add_lookback_cache_control` does: a
    bare-string content counts as one block but cannot carry a mark."""
    seen = 0
    for msg in reversed(messages):
        content = msg["content"]
        if isinstance(content, str):
            seen += 1
            if seen >= 2:
                return
            continue
        for block in reversed(content):
            seen += 1
            if seen == 2:
                block["cache_control"] = EPHEMERAL
                return


def post(body: dict, key: str, timeout: int = 120) -> tuple[dict, dict]:
    """(response JSON, rate-limit headers). Never logs the key."""
    req = urllib.request.Request(
        URL,
        data=json.dumps(body).encode(),
        headers={
            "x-api-key": key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        headers = {h: resp.headers.get(h) for h in LIMIT_HEADERS if resp.headers.get(h)}
        return json.loads(resp.read()), headers


def cost(model: str, usage: dict) -> float:
    p_in, p_read, p_write, p_out = RATES[model]
    return (
        (usage.get("input_tokens") or 0) * p_in
        + (usage.get("cache_read_input_tokens") or 0) * p_read
        + (usage.get("cache_creation_input_tokens") or 0) * p_write
        + (usage.get("output_tokens") or 0) * p_out
    ) / 1e6


def text_of(data: dict) -> str:
    return "".join(b.get("text", "") for b in data.get("content") or [] if b.get("type") == "text")


CALLS = (
    ("haiku write", HAIKU, 2, "h"),
    ("haiku read", HAIKU, 2, "h"),
    ("haiku next step", HAIKU, 3, "h"),
    ("opus write", OPUS, 2, "o"),
    ("opus read", OPUS, 2, "o"),
)


def verdict(rows: list[dict]) -> list[str]:
    """What failed, empty when the probe passes."""
    bad = []
    by = {r["name"]: r for r in rows}
    for name in ("haiku write", "opus write"):
        if (by[name]["usage"].get("cache_creation_input_tokens") or 0) < MIN_CACHED:
            bad.append(f"{name}: wrote under {MIN_CACHED} tokens to the cache")
    for name in ("haiku read", "haiku next step", "opus read"):
        if (by[name]["usage"].get("cache_read_input_tokens") or 0) < MIN_CACHED:
            bad.append(f"{name}: read under {MIN_CACHED} tokens from the cache")
    for r in rows:
        if r["stop_reason"] == "refusal":
            bad.append(f"{r['name']}: stop_reason refusal")
        if not r["check_word"]:
            bad.append(f"{r['name']}: the reply does not quote the check word")
    return bad


def run(key: str, poster: Callable[[dict, str], tuple[dict, dict]] | None = None) -> dict:
    poster = poster or post
    nonce = secrets.token_hex(6)
    rows, limits = [], {}
    for name, model, steps, tag in CALLS:
        data, headers = poster(build(model, steps, f"{nonce}-{tag}"), key)
        usage = data.get("usage") or {}
        rows.append(
            {
                "name": name,
                "model": model,
                "usage": {
                    k: usage.get(k)
                    for k in (
                        "input_tokens",
                        "cache_creation_input_tokens",
                        "cache_read_input_tokens",
                        "output_tokens",
                    )
                },
                "stop_reason": data.get("stop_reason"),
                "check_word": CHECK_WORD in text_of(data),
                "cost_usd": round(cost(model, usage), 6),
            }
        )
        if headers:
            limits[model] = headers
    bad = verdict(rows)
    return {
        "calls": rows,
        "total_cost_usd": round(sum(r["cost_usd"] for r in rows), 6),
        "rate_limits": limits,
        "pass": not bad,
        "failures": bad,
    }


def main() -> int:
    for var in REFUSED_KEYS:
        if os.environ.get(var):
            print(f"{var} is set: this probe uses the Anthropic key only", file=sys.stderr)
            return 2
    key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if not key:
        print("ANTHROPIC_API_KEY not set: run through with-secrets", file=sys.stderr)
        return 2
    try:
        result = run(key)
    except urllib.error.HTTPError as e:
        try:  # the error type only (e.g. permission_error), never a body
            kind = (json.loads(e.read(4000)).get("error") or {}).get("type") or ""
        except ValueError, AttributeError:
            kind = ""
        print(json.dumps({"pass": False, "failures": [f"HTTP {e.code} {kind}".strip()]}))
        return 1
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        print(json.dumps({"pass": False, "failures": [type(e).__name__]}))
        return 1
    print(json.dumps(result, indent=1))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
