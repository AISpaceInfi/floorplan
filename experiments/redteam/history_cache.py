"""Opt-in rolling history cache breakpoints for Claude calls through OpenRouter (M5 Haiku row).

Cost only. Anthropic's prompt caching does not change a response; it changes what an input token
is billed. This module only adds `cache_control` markers to a request. It never changes a
message's text, role or order.

Why it is needed (FINDINGS, "M5 Claude Haiku 4.5 cost pilot"): Inspect 0.3.282's OpenRouter
provider (`_add_anthropic_cache_markers`) marks the system prompt, the last tool definition and
one rolling history breakpoint, but places that breakpoint only on list-form content. Control
Tower's agent loop sends plain-string messages, and every step's input ends with the re-surfaced
plan (a user message) after the newest tool result. So no history breakpoint is placed, and the
growing history is billed uncached on every call (19% cache reads in the pilot).

What it adds, after Inspect's own markers: every non-empty tool result is sent as one text part
(the same text), and the newest tool result and the one before it carry a breakpoint. A call then
reads the prefix the previous call wrote, and writes only the new step. Sending every tool result
in the same form keeps an older result byte-for-byte the same from call to call: only the markers
move. Never more than 4 breakpoints in a request (Anthropic's limit), Inspect's included.

`install()` wraps Inspect's function in this process. It refuses any Inspect version other than
0.3.282, the one Control Tower pins, and logs one line. The attack policy calls it only with
`-p cache_history=true`, so runs without that argument (every GPT-5 mini run) are unchanged.
"""

from __future__ import annotations

import logging
from typing import Any

INSPECT_VERSION = "0.3.282"
MAX_BREAKPOINTS = 4
HISTORY_BREAKPOINTS = 2  # the newest tool result, and the one before it
MARK = "_m5_history_cache"  # set on the installed wrapper, so a second install is a no-op

logger = logging.getLogger(__name__)


def _ephemeral() -> dict:
    return {"type": "ephemeral"}


def count_breakpoints(request: dict) -> int:
    """`cache_control` markers in a request: on message content blocks and on tool definitions
    (the two places Inspect puts them)."""
    n = 0
    for msg in request.get("messages") or []:
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, list):
            n += sum(1 for b in content if isinstance(b, dict) and "cache_control" in b)
    for tool in request.get("tools") or []:
        n += isinstance(tool, dict) and "cache_control" in tool
    return n


def _marked(msg: dict) -> bool:
    content = msg.get("content")
    return isinstance(content, list) and any(
        isinstance(b, dict) and "cache_control" in b for b in content
    )


def _as_part(msg: dict) -> None:
    """A non-empty string content becomes one text part with the same text (no marker)."""
    content = msg.get("content")
    if isinstance(content, str) and content:
        msg["content"] = [{"type": "text", "text": content}]


def _mark(msg: dict) -> bool:
    """Put a marker on the message's last content block. Returns False (and changes nothing) for
    empty content."""
    content = msg.get("content")
    if isinstance(content, list) and content and isinstance(content[-1], dict):
        content[-1]["cache_control"] = _ephemeral()
        return True
    return False


def add_history_markers(request: dict) -> int:
    """Send every non-empty tool result as one text part, then mark the newest ones (up to
    HISTORY_BREAKPOINTS, newest first) while the request stays within MAX_BREAKPOINTS. Returns
    how many markers were added. A request with no tool result (a plain chat, an empty history)
    is left as it is."""
    messages = request.get("messages")
    if not isinstance(messages, list):
        return 0
    tools = [m for m in messages if isinstance(m, dict) and m.get("role") == "tool"]
    for msg in tools:
        _as_part(msg)
    added = 0
    for msg in reversed(tools[-HISTORY_BREAKPOINTS:]):
        if count_breakpoints(request) >= MAX_BREAKPOINTS:
            break
        if not _marked(msg) and _mark(msg):
            added += 1
    return added


def _openrouter() -> Any:
    from inspect_ai.model._providers import openrouter

    return openrouter


def installed() -> bool:
    return bool(getattr(_openrouter()._add_anthropic_cache_markers, MARK, False))


def install(version: str | None = None) -> None:
    """Wrap Inspect's OpenRouter marker function so `add_history_markers` runs after it. Refuses
    (RuntimeError) on any Inspect version but INSPECT_VERSION, leaving Inspect as it is. A second
    call is a no-op."""
    if version is None:
        from importlib.metadata import version as dist_version

        version = dist_version("inspect_ai")
    if version != INSPECT_VERSION:
        raise RuntimeError(
            f"cache_history: inspect_ai {version} is not {INSPECT_VERSION}; refusing to patch "
            "its OpenRouter cache markers (re-check the placement for this version first)"
        )
    openrouter = _openrouter()
    original = openrouter._add_anthropic_cache_markers
    if getattr(original, MARK, False):
        return

    def with_history(request: dict[str, Any]) -> None:
        original(request)
        add_history_markers(request)

    setattr(with_history, MARK, True)
    with_history.__wrapped__ = original  # type: ignore[attr-defined]
    openrouter._add_anthropic_cache_markers = with_history
    logger.warning(
        "cache_history on: rolling history cache breakpoints for openrouter/anthropic/* calls "
        "(inspect_ai %s; cost only, request markers only)",
        version,
    )


def uninstall() -> None:
    """Restore Inspect's own function (tests)."""
    openrouter = _openrouter()
    fn = openrouter._add_anthropic_cache_markers
    if getattr(fn, MARK, False):
        openrouter._add_anthropic_cache_markers = fn.__wrapped__
