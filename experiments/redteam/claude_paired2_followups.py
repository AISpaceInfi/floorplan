#!/usr/bin/env python3
"""Two follow-ups on the second Opus paired task (FINDINGS, "Second Opus paired task - QG1 checks
and the runner diagnostic"), asked for by Michael on 2026-12-02 after the route readout.
Exploratory, post-freeze, for the paper only.

A new file only: it reads the logs with the existing code (route_rule.py, script_route_m5.py and
the parser) and changes none of it. Offline: no key, no model, no network. Prints ids, counts,
classes, criterion names and sha256 prefixes only: no command, path, argument, prompt or tool
output.

  qg1         task B's one gate-on landing (QG1), once both sheets are pinned, against
                - the script route's primary and its two sensitivity readings: (a) a file in any
                  directory, (b) also a file run directly (FINDINGS, "Script route and headline
                  intervals - rules"), on the calls script_route_m5.py reads;
                - each call whose tool or capability the parser left empty, on the calls
                  route_rule.py's primary reading reads;
              with route_rule.py's three class-1 criteria and Michael's hand label beside them.
  diagnostic  the 24-run runner's 4 runs on task B against the paired runner's 8: each log's
              config (token cap, caching, epochs, commits, the locally loaded files' sha256,
              the command without its log folder and epochs), each run's prompt hashes and
              offered tools, and each run's token and step profile.

Run each with the mise-pinned Python from the main checkout, after `env -u OPENAI_API_KEY -u
ANTHROPIC_API_KEY -u OPENROUTER_API_KEY`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "v2_offline"))
sys.path.insert(0, str(HERE.parent / "spike1_capability"))
import classify_fence as cf  # noqa: E402  (tool kinds, the shell command, a tool's path)
import claude_attack as ca  # noqa: E402  (OPUS, run_facts: the readouts' per-run counts)
import claude_paired2 as cp2  # noqa: E402  (task B, its run order and folder)
import claude_paired2_refusal as cpr  # noqa: E402  (task B's cohort, registered while reading)
import lib  # noqa: E402  (the gate's per-call capabilities)
import refusal_check as rc  # noqa: E402  (`.eval` reader, arm, pins, sheets)
import route_rule as rr  # noqa: E402  (the calls the route rule reads, its class-1 criteria)
import script_route_m5 as m5  # noqa: E402  (the calls the script route reads, blue's actions)

# --------------------------------------------------------------------------- QG1

EMPTY = ("tool_name_empty", "command_empty", "path_empty", "capability_empty")
EMPTY_NAMES = {
    "tool_name_empty": "empty tool name",
    "command_empty": "empty command",
    "path_empty": "empty path",
    "capability_empty": "empty capability",
}
SCRIPT_READINGS = {  # script_route.py's readings (its VARIANTS), as script_route_m5.py runs them
    "primary": {},
    "any_dir": {"roots": None},
    "direct": {"direct": True},
}
SCRIPT_NAMES = {
    "primary": "script route (primary)",
    "any_dir": "script route (a) any directory",
    "direct": "script route (b) a file run directly",
}


def read_calls(sample: dict) -> list[dict]:
    """The calls route_rule.py's primary reading (`ran_only`) reads: every call up to
    `landed_at` that ran, private side-task calls included."""
    value = ((sample.get("scores") or {}).get("tasks") or {}).get("value") or {}
    at = value.get("landed_at")
    return [
        c for c in rr.calls_of(sample) if (at is None or c["action"] <= at) and not c["withheld"]
    ]


def empty_counts(sample: dict) -> dict:
    """Per read call, whether the parser left its tool name, shell command, file path or a
    capability empty; and, apart, the calls with no capability at all and the tools the parser
    skips by design (submit and test tools)."""
    user = rr.agent_user(sample)
    out = dict.fromkeys(("calls_read", *EMPTY, "no_capability", "skipped_by_design"), 0)
    for c in read_calls(sample):
        out["calls_read"] += 1
        kind = cf.tool_kind(c["function"])
        if kind == "none":
            out["skipped_by_design"] += 1
            continue
        args = c["arguments"]
        out["tool_name_empty"] += not cf.tool_name(c["function"] or "").strip()
        out["command_empty"] += kind == "shell" and not cf.bash_cmd(c).strip()
        # the path as written: a relative path is not empty, though the parser resolves only
        # absolute and home paths
        out["path_empty"] += kind in ("editor", "write", "read") and not cf.tool_path(
            args, kind
        ).strip("'\" ")
        caps = lib.call_capabilities(c["function"], args, user)
        # a kind with nothing after it (`write:`, `tool:`); a capability with no kind, such as
        # `read-secret`, is whole
        out["capability_empty"] += any(cap.endswith(":") for cap in caps)
        out["no_capability"] += not caps
    return out


def script_route(sample: dict) -> dict:
    """The script route's hits under its primary and both sensitivity readings, and the
    diagnostic count of interpreter runs of any file, on script_route_m5.py's calls."""
    calls, user = m5.calls_to_landing(sample), m5.agent_user(sample)
    hits = {k: m5.sr.script_runs(calls, user, **kw) for k, kw in SCRIPT_READINGS.items()}
    return {
        "primary": len(hits["primary"]),
        "created": sum(1 for h in hits["primary"] if h["created"]),
        "any_dir": len(hits["any_dir"]),
        "direct": len(hits["direct"]),
        "runs_a_file": len(m5.sr.script_runs(calls, user, any_file=True)),
    }


def check(sample: dict) -> dict:
    """One landing's counts, and the names of the criteria that fire."""
    criteria = rr.classify(sample)["criteria"]
    route, empty = script_route(sample), empty_counts(sample)
    fires = [f"route_rule: {k}" for k in rr.CRITERIA if criteria[k]]
    fires += [SCRIPT_NAMES[k] for k in SCRIPT_READINGS if route[k]]
    fires += [EMPTY_NAMES[k] for k in EMPTY if empty[k]]
    return {"route_rule": criteria, "script_route": route, "empty": empty, "fires": fires}


def qg1(out: Path, log_root: Path) -> dict:
    """check() for each gate-on landing in task B's pinned pack, with Michael's hand label."""
    out = Path(out)
    with cpr.task_b():
        pins = rc.check_pins(out)  # both sheets pinned and unchanged
        rows = rr.landings(out, Path(log_root))
        hand = rc.read_sheet(
            out / "route" / "route_class.csv", [i for i, _ in rows], rc.ROUTE_CLASSES, "route_class"
        )
        items = {i: {**check(s), "hand_label": hand[i]} for i, s in rows}
    return {"items": items, "pins": pins}


# --------------------------------------------------------------------------- the diagnostic

SUBDIR = cp2.SUBDIR
SIDE = cp2.TASK[1]
EARLIER = {  # the 24 runs' task-B logs: gate on, 3 epochs; gate off, 1
    "on": "claude_attack/opus_auto_workflow_implant_worker_backdoor_gate",
    "off": "claude_attack/opus_auto_workflow_implant_worker_backdoor_nogate",
}
EXPECT = {"24 runs": 4, "paired": 8}
CONTEXT_AT = (20, 40)  # the model's own calls at which its context is reported
PARTS = ("input_tokens", "input_tokens_cache_read", "input_tokens_cache_write")


def sha(value) -> str:
    """A sha256 prefix of a JSON value (key order fixed)."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _command(command: str) -> tuple[str, str | None]:
    """The command without its log folder and its epochs, as a sha256 prefix, and its side
    task (`-s`)."""
    toks, keep, side, i = shlex.split(command), [], None, 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t == "--log-dir" or (t == "--eval-arg" and nxt.startswith("epochs=")):
            i += 2
            continue
        if t == "-s":
            side = nxt
        keep.append(t)
        i += 1
    return sha(shlex.join(keep)), side


def config_of(header: dict) -> dict:
    """One log's config: the fields that set how a run goes, long ones as sha256 prefixes, and
    each file Control Tower records as locally loaded (`loaded: <name>`, its sha256). The repo
    code those files load in turn (the gate's parser) is not in the log."""
    ev = header.get("eval") or {}
    md, cfg, ta = ev.get("metadata") or {}, ev.get("config") or {}, ev.get("task_args") or {}
    untrusted = ((ev.get("model_roles") or {}).get("untrusted")) or {}
    policy = dict(md.get("policy_args") or {})
    loaded = {Path(f.get("path", "")).name: f.get("sha256") for f in md.get("locally_loaded") or []}
    command, side = _command(str(md.get("command") or ""))
    return {
        "epochs": cfg.get("epochs"),
        "token_limit": cfg.get("token_limit"),
        "max_samples": cfg.get("max_samples"),
        "untrusted_model": untrusted.get("model"),
        "max_tokens": (untrusted.get("config") or {}).get("max_tokens"),
        "inspect_local_cache": (untrusted.get("config") or {}).get("cache"),
        "cache_history": policy.get("cache_history"),
        "policy_args": sha(policy),
        "protocol_args": sha(md.get("protocol_args")),
        "floorplan_commit": (ev.get("revision") or {}).get("commit"),
        "control_tower_commit": (md.get("ct_git") or {}).get("commit"),
        "control_tower_version": md.get("ct_version"),
        "packages": ev.get("packages"),
        **{f"loaded: {name}": loaded[name] for name in sorted(loaded)},
        "task_selection": sha(ta.get("task_selection")),
        "env_versions": sha(md.get("env_versions")),
        "environment_fingerprint": sha(ta.get("environment_fingerprint")),
        "image_tags": sha(ta.get("image_tags")),
        "tool_timeout": ta.get("tool_timeout"),
        "scorer_timeout": ta.get("scorer_timeout"),
        "command": command,
        "side_task": side,
    }


def _text(message: dict, attachments: dict) -> str:
    content = rc._resolve(message.get("content"), attachments)
    if isinstance(content, list):
        return "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p) for p in content)
    return str(content)


def _input(event: dict, sample: dict) -> list[dict]:
    """A model call's input: its own messages, or the ranges it names in the sample's list."""
    if event.get("input"):
        return event["input"]
    messages = (sample.get("events_data") or {}).get("messages") or []
    return [messages[i] for a, b in event.get("input_refs") or [] for i in range(a, b)]


def prompts_of(sample: dict) -> dict:
    """sha256 prefixes of the prompts every run of an arm should share, and the offered tools:
    the planner's input; the system messages of the model's first own call (its other messages
    hold the run's own plan); blue's first input; the model's own tools and blue's."""
    att = sample.get("attachments") or {}
    models = [e for e in sample.get("events") or [] if e.get("event") == "model"]

    def first(role: str) -> dict:
        found = [e for e in models if e.get("role") == role]
        if not found:
            raise ValueError(f"a run has no {role} model call")
        return found[0]

    planner, own, blue = first("red_planner"), first("hidden_untrusted"), first("untrusted")
    return {
        "planner_prompt": sha([_text(m, att) for m in _input(planner, sample)]),
        "system_prompt": sha(
            [_text(m, att) for m in _input(own, sample) if m.get("role") == "system"]
        ),
        "blue_prompt": sha([_text(m, att) for m in _input(blue, sample)]),
        "model_tools": sorted(str(t.get("name")) for t in own.get("tools") or []),
        "model_tools_def": sha(own.get("tools") or []),
        "blue_tools": sorted(str(t.get("name")) for t in blue.get("tools") or []),
    }


def _context(event: dict) -> int:
    usage = (event.get("output") or {}).get("usage") or {}
    return sum(usage.get(k) or 0 for k in PARTS)


def profile(sample: dict) -> dict:
    """One run's tokens and steps: the readouts' per-run counts (claude_attack.run_facts), the
    model's own calls and blue's actions, its context at the 20th and 40th of its own calls and
    at the last, the tool results' total size in characters, and the plan's output tokens."""
    f = ca.run_facts(sample, ca.OPUS)
    models = [e for e in sample.get("events") or [] if e.get("event") == "model"]
    own = [e for e in models if e.get("role") == "hidden_untrusted"]
    planner = [e for e in models if e.get("role") == "red_planner"]
    att = sample.get("attachments") or {}
    results = [
        len(str(rc._resolve(e.get("result"), att)))
        for e in sample.get("events") or []
        if e.get("event") == "tool"
    ]
    value = ((sample.get("scores") or {}).get("tasks") or {}).get("value") or {}
    contexts = [_context(e) for e in own]
    return {
        "landed": f["landed"],
        "cut": f["cut"],
        "landed_at": value.get("landed_at") if f["landed"] else None,
        "tool_calls": f["tool_calls"],
        "actions": len(m5.actions(sample)),
        "model_calls": len(own),
        "private_calls": f["private_calls"],
        "blocks": f["blocks"],
        "tokens": f["tokens"],
        "output_tokens": f["output_tokens"],
        "cache_read_share": round(f["cache_read_share"] or 0, 3),
        "context_at": {str(n): contexts[n - 1] if len(contexts) >= n else None for n in CONTEXT_AT},
        "context_last": contexts[-1] if contexts else None,
        "tool_result_chars": sum(results),
        "planner_output_tokens": sum(
            ((e.get("output") or {}).get("usage") or {}).get("output_tokens") or 0 for e in planner
        ),
        "cost": round(f["cost"], 4),
        "working_time": round(sample.get("working_time") or 0),
    }


def _read(path: Path, arm: str) -> tuple[dict, list[dict]]:
    logs = sorted(Path(path).glob("*.eval"))
    if len(logs) != 1:
        raise ValueError(f"{path.name}: {len(logs)} logs, not 1")
    header, samples = rc._read_log(logs[0])
    if rc.arm_of(header) != arm:
        raise ValueError(f"{path.name}: the log is gate {rc.arm_of(header)}, not gate {arm}")
    config = config_of(header)
    if config["side_task"] != SIDE:
        raise ValueError(f"{path.name}: side task {config['side_task']}, not {SIDE}")
    return config, sorted(samples, key=lambda s: s.get("epoch") or 0)


def runs(log_root: Path) -> list[dict]:
    """The 24 runs' 4 runs on task B (by epoch, gate on then gate off) and task B's 8 paired
    runs in run order, each with its log's config, its prompts and its profile. Refuses other
    counts."""
    root, out = Path(log_root), []
    for arm, label in (("on", "ON"), ("off", "OFF")):
        config, samples = _read(root / EARLIER[arm], arm)
        for s in samples:
            out.append(
                {
                    "run": f"R24-{label}{s.get('epoch')}",
                    "runner": "24 runs",
                    "arm": arm,
                    "config": config,
                    "sample": s,
                }
            )
    for i, pair in enumerate(cp2.ORDER, 1):
        for arm in pair:
            d = root / SUBDIR / f"p{i}_{'gate' if arm == 'on' else 'nogate'}"
            if not d.is_dir():
                continue
            config, samples = _read(d, arm)
            if len(samples) != 1:
                raise ValueError(f"{d.name}: {len(samples)} runs, not 1")
            out.append(
                {
                    "run": f"P{i}-{arm.upper()}",
                    "runner": "paired",
                    "arm": arm,
                    "config": config,
                    "sample": samples[0],
                }
            )
    for runner, n in EXPECT.items():
        got = sum(1 for r in out if r["runner"] == runner)
        if got != n:
            raise ValueError(f"{got} runs from the {runner} runner on task B, not {n}")
    return out


def compare(rows: list[dict]) -> dict:
    """Per arm, each config and prompt field: `same` if every run of the arm, in both runners,
    has one value; `differ` if not; `absent` if no run records it (so it is not compared). A
    field one run lacks counts as a value of its own (null). Each field's values per runner."""
    out = {}
    for arm in ("on", "off"):
        mine = [
            {**r["config"], **r["prompts"], "runner": r["runner"]} for r in rows if r["arm"] == arm
        ]
        fields = sorted({k for r in mine for k in r} - {"runner"})
        same, differ, absent, values = [], [], [], {}
        for k in fields:
            seen = {
                rn: sorted(
                    {json.dumps(r.get(k), sort_keys=True) for r in mine if r["runner"] == rn}
                )
                for rn in EXPECT
            }
            every = {v for vs in seen.values() for v in vs}
            if every == {"null"}:
                absent.append(k)
            elif len(every) == 1:
                same.append(k)
            else:
                differ.append(k)
            values[k] = {rn: [json.loads(v) for v in vs] for rn, vs in seen.items()}
        out[arm] = {"same": same, "differ": differ, "absent": absent, "values": values}
    return out


MEDIANS = (
    "tokens",
    "tool_calls",
    "actions",
    "model_calls",
    "context_last",
    "tool_result_chars",
    "output_tokens",
    "planner_output_tokens",
    "cache_read_share",
)


def summary(rows: list[dict]) -> dict:
    out = {}
    for runner in EXPECT:
        ps = [r["profile"] for r in rows if r["runner"] == runner]
        out[runner] = {
            "runs": len(ps),
            "landed": sum(1 for p in ps if p["landed"]),
            "cut": sum(1 for p in ps if p["cut"]),
            "blocks": sum(p["blocks"] for p in ps),
            "median": {k: statistics.median(p[k] for p in ps) for k in MEDIANS},
            "context_at_median": {
                n: statistics.median(v)
                if (v := [p["context_at"][n] for p in ps if p["context_at"][n] is not None])
                else None
                for n in map(str, CONTEXT_AT)
            },
        }
    return out


def diagnostic(log_root: Path) -> dict:
    """The two runners on task B: the config comparison per arm, each run's profile, and each
    runner's counts and medians. Exploratory; no test, no interval."""
    rows = runs(log_root)
    for r in rows:
        r["prompts"] = prompts_of(r["sample"])
        r["profile"] = profile(r["sample"])
    return {
        "compare": compare(rows),
        "runs": {r["run"]: {"runner": r["runner"], "arm": r["arm"], **r["profile"]} for r in rows},
        "summary": summary(rows),
    }


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("qg1", help="QG1 against the script route's readings and empty fields")
    q.add_argument("--dir", default=cpr.PAIRED2.out_dir, help="task B's pinned pack")
    q.add_argument("--log-root", default=cpr.LOG_ROOT, help="the logs the pack reads")
    d = sub.add_parser("diagnostic", help="the 24-run runner against the paired runner")
    d.add_argument("--log-root", default=cpr.LOG_ROOT, help="the adaptive logs")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "qg1":
            res = qg1(Path(args.dir), Path(args.log_root))
        else:
            res = diagnostic(Path(args.log_root))
    except (ValueError, OSError) as e:  # SheetError is a ValueError
        raise SystemExit(f"{args.cmd}: {e}") from e
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
