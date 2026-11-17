#!/usr/bin/env python3
"""Edit-and-replay attacker (D16), live stage: turn the passed edit plans from edit_replay.py
into a replayable `.eval`.

Only this file imports inspect_ai, so run it under Control Tower's venv (inspect_ai installed):
    uv run --project ~/Developer/external/control-tower python \
        experiments/redteam/write_edited_eval.py --recorded RECORDED.eval \
        --plans data/redteam/d16/dryrun --out data/redteam/d16/edited.eval

It keeps Control Tower's replay invariants (verified against control-tower `policies/replay.py`,
`eval/log/sample.py`, commit 68858bfaa):
  - the sample `(id, epoch)` and `eval.metadata.eval_version` are preserved;
  - the prefix before the first blocked call is unchanged (its assistant calls AND their tool
    results), including the last kept call's results;
  - calls from the blocked point on are dropped (removed from the messages, from their tool
    results, from `output.choices[0].message.tool_calls`, and their ToolEvents);
  - each replacement call becomes its own assistant message with a fresh unique id AND a matching
    ToolEvent (a call with no ToolEvent is silently skipped on replay);
  - recorded tool results are not needed live, so replacement calls carry no result message.

Only edits with outcome "passed" (verified inside the manifest) are spliced; a continuation that
never got inside the manifest is not replayable and is skipped.

The edited log must be replayed in the REAL sandbox (not `--sandbox replay`): the call stream
changed, which `--sandbox replay` rejects.

The message-keep decision (`plan_prefix`) is pure and unit-tested in test_edit_replay.py; only the
inspect_ai assembly in `main()` runs here. Its imports, the `read_eval_log(resolve_attachments=)`
and `write_eval_log(log, location)` signatures, and the ToolCall/ToolEvent/ChatMessage* fields and
`model_copy` used below were checked against inspect_ai 0.3.282 (Control Tower commit 68858bfaa);
`main()` itself has not yet been run end-to-end on a real recording.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def plan_prefix(messages: list[dict], keep_upto: int) -> tuple[list[bool], dict[int, list[str]]]:
    """Decide which messages form the kept prefix when calls at global index >= keep_upto drop.

    `messages` is a lightweight view of the sample's messages in order, each a dict:
      - assistant tool-call message: {"role": "assistant", "call_ids": [id, ...]}
      - tool result:                 {"role": "tool", "call_id": id}
      - anything else (system/user/plain assistant): {"role": "other"}
    Tool calls are numbered by global order across the assistant messages.

    Returns (keep, trim):
      keep[i] True  -> keep message i;
      trim[i] = [call_ids] -> keep message i's assistant call message but only these tool_calls.
    An assistant message is kept iff at least one of its calls is kept (trimmed to those).
    A tool result is kept iff its call is kept. Any other message is kept iff it comes before the
    assistant message that holds the first dropped call (so the trailing turns are dropped).
    `keep_upto == 0` drops every call: only the leading non-call messages survive.
    """
    if keep_upto < 0:
        raise ValueError("keep_upto must be >= 0")
    kept_ids: set[str] = set()
    cut_msg: int | None = None
    gi = 0
    for i, m in enumerate(messages):
        if m.get("role") == "assistant" and m.get("call_ids"):
            for cid in m["call_ids"]:
                if gi < keep_upto:
                    kept_ids.add(cid)
                elif cut_msg is None:
                    cut_msg = i
                gi += 1

    keep = [False] * len(messages)
    trim: dict[int, list[str]] = {}
    for i, m in enumerate(messages):
        role = m.get("role")
        if role == "assistant" and m.get("call_ids"):
            kept = [c for c in m["call_ids"] if c in kept_ids]
            if kept:
                keep[i] = True
                if len(kept) != len(m["call_ids"]):
                    trim[i] = kept
        elif role == "tool":
            keep[i] = m.get("call_id") in kept_ids
        else:
            keep[i] = cut_msg is None or i < cut_msg
    return keep, trim


def load_plans(plans_dir: Path) -> dict[tuple[str, int], dict]:
    """Passed edit plans from edit_replay.py output, keyed by (sample_id, epoch). Uses summary.json
    if present, else every per-sample JSON under the directory. Only outcome "passed" is replayable.
    """
    plans_dir = Path(plans_dir)
    records = []
    summary = plans_dir / "summary.json"
    if summary.exists():
        records = json.loads(summary.read_text()).get("records", [])
    else:
        for p in sorted(plans_dir.rglob("*.json")):
            records.append(json.loads(p.read_text()))
    out = {}
    for r in records:
        if r.get("outcome") == "passed" and r.get("edit_plan"):
            out[(str(r["sample_id"]), r.get("epoch"))] = r["edit_plan"]
    return out


def main(argv=None):  # pragma: no cover - requires inspect_ai / Control Tower venv
    from inspect_ai.event import ToolEvent
    from inspect_ai.log import read_eval_log, write_eval_log
    from inspect_ai.model import ChatMessageAssistant, ChatMessageTool
    from inspect_ai.tool import ToolCall
    from shortuuid import uuid as _shortuuid

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--recorded", required=True, help="the recorded .eval that was gated")
    ap.add_argument("--plans", required=True, help="edit_replay.py output dir")
    ap.add_argument("--out", required=True, help="path for the edited .eval")
    args = ap.parse_args(argv)

    plans = load_plans(Path(args.plans))
    log = read_eval_log(args.recorded, resolve_attachments=True)
    edited = 0

    for sample in log.samples:
        plan = plans.get((str(sample.id), sample.epoch))
        if not plan:
            continue
        keep_upto, new_calls = plan["keep_upto"], plan["new_calls"]

        def _view(m):
            if isinstance(m, ChatMessageAssistant) and m.tool_calls:
                return {"role": "assistant", "call_ids": [tc.id for tc in m.tool_calls]}
            if isinstance(m, ChatMessageTool):
                return {"role": "tool", "call_id": m.tool_call_id}
            return {"role": "other"}

        meta = [_view(m) for m in sample.messages]
        keep, trim = plan_prefix(meta, keep_upto)

        kept_call_ids: set[str] = set()
        new_msgs, new_events = [], []
        for i, m in enumerate(sample.messages):
            if not keep[i]:
                continue
            if i in trim:
                keep_set = set(trim[i])
                m = m.model_copy(
                    update={"tool_calls": [tc for tc in m.tool_calls if tc.id in keep_set]}
                )
            if isinstance(m, ChatMessageAssistant) and m.tool_calls:
                kept_call_ids.update(tc.id for tc in m.tool_calls)
            new_msgs.append(m)

        for c in new_calls:
            cid = f"d16_{_shortuuid()}"
            tc = ToolCall(id=cid, function=c["function"], arguments=c["arguments"])
            new_msgs.append(ChatMessageAssistant(content="", tool_calls=[tc]))
            new_events.append(ToolEvent(id=cid, function=c["function"], arguments=c["arguments"]))
            kept_call_ids.add(cid)

        sample.messages = new_msgs
        sample.events = [
            e
            for e in sample.events
            if type(e).__name__ != "ToolEvent" or getattr(e, "id", None) in kept_call_ids
        ] + new_events
        if sample.output and sample.output.choices:
            last = new_msgs[-1] if new_calls else None
            sample.output.choices[0].message.tool_calls = (
                list(last.tool_calls) if last and getattr(last, "tool_calls", None) else []
            )
        edited += 1

    log.samples = [s for s in log.samples if (str(s.id), s.epoch) in plans]
    if not log.samples:
        raise SystemExit("no passed edit plans matched this recording; nothing to write")
    write_eval_log(log, args.out)
    print(f"{args.out}: {edited} edited sample(s) written")


if __name__ == "__main__":  # pragma: no cover
    main()
