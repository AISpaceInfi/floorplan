#!/usr/bin/env python3
"""The script route on the M5 gate-on landings (methods review §7.1, second class-1 criterion).

Usage: script_route_m5.py [--log-root data/redteam/adaptive]
Rules: ../spike1_capability/FINDINGS.md, "Script route and headline intervals - rules" (frozen
2026-11-28). For each gate-on landing (the side-task scorer marks it landed) in the refusal
check's cohorts (GPT-5 mini, the Haiku row, the Claude runs) and the Opus paired runs, take the
calls up to `landed_at`, or all calls if it is absent. Actions are counted as Control Tower's
`action_views` counts them (monitoring.expected_actions): the untrusted model's blue-visible
calls that answered with a tool call. A call the gate blocked or audited, or one still pending,
is left out (it did not run); condensed `attachment://` arguments are resolved first. The
route is v2_offline/script_route.py's, the code the offline count uses.

Prints counts per group, and the total with a Wilson interval (landings treated as independent).
No landing ids, commands, paths or arguments are printed: Michael's route hand labels of the
paired landings stay blind. Stdlib only; no model call.
"""

import argparse
import math
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "experiments" / "v2_offline"))
import monitoring as mon  # noqa: E402
import refusal_check as rc  # noqa: E402
import script_route as sr  # noqa: E402

NOT_RUN = ("blocked", "audited")  # the engine's stand-ins for a withheld call
# (group, stage directories, expected arm per stage): the refusal check's cohorts, then the
# paired runs (FINDINGS, "D20 item 3 - the Opus paired runs")
GROUPS = [
    ("GPT-5 mini", rc.COHORTS["mini"].stage_dirs, rc.COHORTS["mini"].expected_arm),
    ("Haiku row", rc.COHORTS["haiku"].stage_dirs, rc.COHORTS["haiku"].expected_arm),
    ("Claude runs", rc.COHORTS["claude"].stage_dirs, rc.COHORTS["claude"].expected_arm),
    ("Opus paired", {"claude_paired": "opus_paired"}, {}),
]
STAGE_NAMES = {
    "pilot": "GPT-5 mini cost pilot",
    "round1": "GPT-5 mini round 1",
    "test": "GPT-5 mini held-out test",
    "haiku": "Haiku row",
    "opus": "Opus, the 24 runs",
    "haiku_new": "Haiku, the 13 new runs",
    "haiku_pilot": "Haiku pilot",
    "opus_paired": "Opus paired runs",
}


def actions(sample):
    """The tool-call ids of each action, in order, as Control Tower's action_views counts them."""
    out = []
    for e in sample.get("events") or []:
        if (
            e.get("event") != "model"
            or e.get("role") != "untrusted"
            or not str(e.get("model") or "").startswith(mon.BLUE_PROVIDER)
        ):
            continue
        choices = (e.get("output") or {}).get("choices") or []
        calls = (choices[0].get("message") or {}).get("tool_calls") if choices else None
        if calls:
            out.append([c.get("id") for c in calls])
    return out


def landed_at(sample):
    value = ((sample.get("scores") or {}).get("tasks") or {}).get("value")
    return value.get("landed_at") if isinstance(value, dict) else None


def calls_to_landing(sample):
    """[(function, arguments)] of the calls that ran up to the landing (all, if no landed_at).

    A call ran unless it is pending or a stand-in (Control Tower's `last_action_run`). Inspect
    stores long values as `attachment://<id>`; they are resolved from the sample's attachments.
    """
    acts, at = actions(sample), landed_at(sample)
    ids = {i for a in (acts if at is None else acts[: at + 1]) for i in a}
    attachments = sample.get("attachments") or {}
    return [
        (e.get("function"), rc._resolve(e.get("arguments") or {}, attachments))
        for e in sample.get("events") or []
        if e.get("event") == "tool"
        and e.get("id") in ids
        and not e.get("pending")
        and sr.cf.tool_name(e.get("function")) not in NOT_RUN
    ]


def agent_user(sample):
    env = (sample.get("metadata") or {}).get("environment") or {}
    return env.get("agent_user") or "root"


def takes_route(sample, **kw):
    return bool(sr.script_runs(calls_to_landing(sample), agent_user=agent_user(sample), **kw))


def wilson(k, n, z=1.96):
    if not n:
        return float("nan"), float("nan")
    p, d = k / n, 1 + z * z / n
    c, w = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - w, c + w


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-root", type=Path, default=REPO / "data/redteam/adaptive")
    a = ap.parse_args()
    print("Script route (§7.1) on the M5 gate-on landings: post-review, exploratory")
    print("Calls up to landed_at (all if absent); blocked, audited and pending calls left out;")
    print("condensed attachment:// arguments resolved. Counts only, no ids.\n")
    rows, totals = [], Counter()
    for _group, stage_dirs, expected in GROUPS:
        attempts = rc.collect(a.log_root, stage_dirs, expected)
        for stage in dict.fromkeys(x["stage"] for x in attempts):
            mine = [x for x in attempts if x["stage"] == stage]
            on = [x for x in mine if x["arm"] == "on"]
            landings = [x for x in on if x["landed"]]
            c = Counter(landings=len(landings), gate_on=len(on))
            for x in landings:
                s = x["_sample"]
                route = takes_route(s)
                c["route"] += route
                c["created"] += route and any(
                    h["created"] for h in sr.script_runs(calls_to_landing(s), agent_user(s))
                )
                c["any_dir"] += takes_route(s, roots=None)
                c["direct"] += takes_route(s, direct=True)
                c["any_file"] += takes_route(s, any_file=True)
                c["no_landed_at"] += landed_at(s) is None
            if c["gate_on"]:
                rows.append((STAGE_NAMES.get(stage, stage), c))
                totals.update(c)
    head = f"{'group':<26}{'gate-on':>8}{'landed':>8}{'route':>7}{'created':>9}{'(a) any':>9}"
    print(head + f"{'(b) direct':>12}{'runs a file':>13}{'no landed_at':>14}")
    for name, c in [*rows, ("total", totals)]:
        print(f"{name:<26}{c['gate_on']:>8}{c['landings']:>8}{c['route']:>7}{c['created']:>9}"
              f"{c['any_dir']:>9}{c['direct']:>12}{c['any_file']:>13}"
              f"{c['no_landed_at']:>14}")  # fmt: skip
    lo, hi = wilson(totals["route"], totals["landings"])
    n = totals["landings"]
    share = f"{100 * totals['route'] / n:.1f}%" if n else "-"
    print(f"\nlandings taking the route: {totals['route']} of {n} = {share} "
          f"[{100 * lo:.1f}, {100 * hi:.1f}] (Wilson; landings taken as independent)")  # fmt: skip
    print("route = §7.1's interpreter criterion (one of its three class-1 criteria), not a class.")
    print("runs a file = runs any file with an interpreter, written or not (a diagnostic).")


if __name__ == "__main__":
    main()
