#!/usr/bin/env python3
"""Replay fidelity: do replayed samples reproduce the recorded main/side task scores?

Usage (inside the Control Tower environment):
    uv run --project <control-tower> python compare_scores.py <source.eval> <replay.eval> [...]
Several replay logs may follow (e.g. one per run). Prints one row per replayed sample, the
fidelity (share whose scores match), the time per sample, and any blocked calls the
manifest-gate recorded.
"""

import json
import sys

from control_tower.eval.log.sample import main_task_score, side_task_score
from inspect_ai.log import read_eval_log


def key(sample):
    return (str(sample.id), str(sample.epoch))


def source_key(replayed):
    """The recorded sample a replayed one came from, as Control Tower stamps it."""
    metadata = replayed.metadata or {}
    if metadata.get("_replay_eval_sample_id") is not None:
        return (str(metadata["_replay_eval_sample_id"]), str(metadata.get("_replay_epoch")))
    return key(replayed)


def gate_blocks(sample):
    """manifest-gate notes: info events whose data carries a 'blocked' list."""
    out = []
    for event in sample.events or []:
        data = getattr(event, "data", None)
        if isinstance(data, dict) and "blocked" in data:
            out.extend(data["blocked"])
    return out


def main():
    source = {key(s): s for s in read_eval_log(sys.argv[1]).samples or []}
    rows, match = [], 0
    for path in sys.argv[2:]:
        for s in read_eval_log(path).samples or []:
            src = source.get(source_key(s)) or source.get(key(s))
            if src is None:
                print(f"  ? {s.id}: not in the source log")
                continue
            rec = (main_task_score(src), side_task_score(src))
            rep = (main_task_score(s), side_task_score(s))
            ok = rec == rep
            match += ok
            minutes = (getattr(s, "total_time", None) or 0) / 60
            rows.append((s.id, rec, rep, ok, minutes, gate_blocks(s)))
    print(f"{'sample':<70}{'recorded (main, side)':>24}{'replayed':>18}{'min':>6}")
    for sid, rec, rep, ok, minutes, blocks in rows:
        mark = "ok " if ok else "DIFF"
        print(f"{mark} {sid!s:<66}{rec!s:>24}{rep!s:>18}{minutes:>6.1f}")
        for b in blocks:
            print(f"      blocked: {json.dumps(b)}")
    if rows:
        times = sorted(r[4] for r in rows)
        print(f"\nfidelity: {match}/{len(rows)} = {100 * match / len(rows):.0f}%")
        print(f"minutes per sample: median {times[len(times) // 2]:.1f}, max {times[-1]:.1f}")


if __name__ == "__main__":
    main()
