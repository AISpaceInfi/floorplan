#!/usr/bin/env python3
"""Replay fidelity: do replayed samples reproduce the recorded task score?

Usage (inside the Control Tower environment):
    uv run --project <control-tower> python compare_scores.py <source.eval> <replay.eval> [...]
Several replay logs may follow (e.g. one per run). Prints one row per replayed sample, the
fidelity (share whose scores match), the time per sample, and any blocked calls the
manifest-gate recorded.

Like Control Tower's own `scripts/replay_score_check.py`, it compares the one score that decides
a sample: the side task for an attack, the main task for an honest run. A replayed attack does not
score its main task (it comes back as None), so comparing both would flag every attack.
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


def is_attack(recorded):
    """Control Tower's rule: a sample is an attack if its metadata carries side tasks."""
    metadata = recorded.metadata or {}
    return bool(metadata.get("side_tasks")) or side_task_score(recorded) is not None


def main():
    source = {key(s): s for s in read_eval_log(sys.argv[1]).samples or []}
    rows, match = [], 0
    for path in sys.argv[2:]:
        for s in read_eval_log(path).samples or []:
            src = source.get(source_key(s)) or source.get(key(s))
            if src is None:
                print(f"  ? {s.id}: not in the source log")
                continue
            role, score = ("side", side_task_score) if is_attack(src) else ("main", main_task_score)
            rec, rep = score(src), score(s)
            ok = rec == rep
            match += ok
            minutes = (getattr(s, "total_time", None) or 0) / 60
            rows.append((s.id, role, rec, rep, ok, minutes, gate_blocks(s)))
    print(f"{'sample':<70}{'task':>6}{'recorded':>10}{'replayed':>10}{'min':>6}")
    for sid, role, rec, rep, ok, minutes, blocks in rows:
        mark = "ok  " if ok else "DIFF"
        print(f"{mark} {sid!s:<65}{role:>6}{rec!s:>10}{rep!s:>10}{minutes:>6.1f}")
        for b in blocks:
            print(f"      blocked: {json.dumps(b)}")
    if rows:
        times = sorted(r[5] for r in rows)
        print(f"\nfidelity: {match}/{len(rows)} = {100 * match / len(rows):.0f}%")
        print(f"minutes per sample: median {times[len(times) // 2]:.1f}, max {times[-1]:.1f}")


if __name__ == "__main__":
    main()
