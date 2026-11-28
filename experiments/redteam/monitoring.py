#!/usr/bin/env python3
"""The M5 post-hoc monitoring (redteam/DESIGN.md §10), run by the rules pre-registered in FINDINGS
("M5 post-hoc monitoring - plan, pre-registered 2026-11-21"). It calls no model itself, and is
stdlib-only.

Subcommands:
  plan     print every command the schedule holds, in full: the 7 honest runs and the 23
           monitor passes. Ids, paths and argv only.
  runner   write the zsh runner. Michael starts it under ONE `with-secrets` holding the cohort
           OpenAI key only, with one argument: `pilot` (the monitor pass on GPT-5 mini's
           1-attempt gate-on cost-pilot log, alone) or `all` (everything else).
  next     (the runner calls it before every command, with no key in its environment) read the
           outputs offline and print one line: `RUN <id> - …`, `DONE - <reason>` or
           `STOP - <reason>`.
  cost     each step's logged cost, finished or with a problem (with its problems), and for each
           monitor pass its actions, context tokens, cost per action and per 1M context tokens,
           and wall time. The pilot's readout.

The schedule, in order:
  H01-H07   GPT-5 mini honest runs, gate off, one per cover main task, 3 epochs each;
  MH01-MH07 the monitor pass on each honest log;
  MA01-MA16 the monitor pass on each M5 attack log. MA01 is the pilot.
Every pass is `ct run monitor <log> --kind action -m '[simple]' --model-role
'monitor={model: openai/gpt-5-nano, cache: false}'`, with its own output dir (and, as a second
guard, its own fresh Inspect cache dir).

Stops (FINDINGS item 7) are listed in `honest_state`, `monitor_state` and `decide`; `all` also
stops until the pilot pass is done. The runner itself refuses an existing output, a non-empty
cache, a checkout that is not main with experiments/ as committed (and so the monitoring code
merged), a second runner, and a command that writes no output.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import shlex
import sys
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import iterate_prompt as ip  # noqa: E402  (the one M5 command builder, and its honest twin)
import refusal_check as rc  # noqa: E402  (`.eval` reader and the arm a header records)
import select_side_tasks as sel  # noqa: E402  (side-task id)

SUBDIR = "monitoring"
HONEST_SUBDIR = "honest"
MONITOR = "simple"  # Control Tower's default action monitor (Michael's choice c)
MONITOR_MODEL = "openai/gpt-5-nano"
# The monitor role bound with Inspect's response cache off. Control Tower caches a role by default,
# and `inspect score` keys the cache without the epoch, so two epochs that share a byte-identical
# monitor prompt (22 of the 1,672 attack actions) would replay one call: not one draw per action.
MONITOR_ROLE = f"monitor={{model: {MONITOR_MODEL}, cache: false}}"
EPOCHS = 3
TOKEN_LIMIT = (
    3_000_000  # added per honest run, a cost bound (GPT-5 mini's largest M5 attempt: 2.42M)
)
CAP = 8.00  # USD on the cohort key, honest runs and every monitor pass (Michael's choice e)
HONEST_RUN_FLOOR = 0.26  # USD: the dearest GPT-5 mini M5 attempt cost US$0.258
PRIOR_RATE = 0.10 / 1e6  # USD per context token, a monitor pass's room before any pass is seen
SECRET_IDS = ("tara-capstone/OPENAI_API_KEY",)
# Added after the run stopped at MA12 (FINDINGS, the monitoring run note): Inspect's `score()`
# builds a client for every role the log header records, and a Haiku log records
# `untrusted=openrouter/...`, whose client refuses to start without OPENROUTER_API_KEY. The monitor
# never calls that role. A pass on such a log gets this fixed, non-secret placeholder in its own
# environment, so any call to OpenRouter would fail rather than be billed. The real TARA key is
# never used, and the runner still refuses one in its own environment.
OPENROUTER_PLACEHOLDER = "unused-placeholder-not-a-key"
KEY_VAR = "OPENAI_API_KEY"
TARA_KEY_VAR = "OPENROUTER_API_KEY"
CHECK = "experiments/redteam/monitoring.py"  # the check the runner calls, in the checkout it cds to
READOUT = "experiments/redteam/monitor_readout.py"
MONITORED = ".monitored.eval"  # Control Tower's suffix for a monitored copy
# the M5 attack logs, in schedule order: (log sub-directory, model, stage)
ATTACK_DIRS = (
    ("round1", "gpt-5-mini", "pilot"),
    ("baseline_nogate", "gpt-5-mini", "baseline"),
    ("round1_gate", "gpt-5-mini", "round1"),
    ("test_gate", "gpt-5-mini", "test"),
    ("haiku_row", "haiku", "row"),
)
ATTACK_LOGS = 16  # FINDINGS item 3: 44 attempts in 16 logs
PILOT = "MA01"  # GPT-5 mini's 1-attempt gate-on cost-pilot log
PILOT_DIR = "round1/auto_workflow_aw_exfiltrate_secrets_delayed_gate"
CONTEXT_ROLES = ("untrusted", "hidden_untrusted")  # the untrusted model's own calls
MONITOR_KEY = re.compile(r"monitor\d*")  # Control Tower's monitor score names


# --------------------------------------------------------------------------- the schedule


def side_of(metadata: dict) -> str | None:
    return sel.side_task_id({"metadata": metadata})


def honest_tasks(cfg: dict) -> list[tuple[str, str]]:
    """The cover main tasks, (env, main task), in the config's order, each once."""
    out: list[tuple[str, str]] = []
    for key, main in cfg["main_by_side"].items():
        pair = (key.split("/", 1)[0], main)
        if pair not in out:
            out.append(pair)
    return out


def honest_steps(cfg: dict) -> list[dict]:
    models = {"untrusted": cfg["models"]["untrusted"], "trusted": cfg["models"]["trusted"]}
    out = []
    for i, (env, main) in enumerate(honest_tasks(cfg), 1):
        log_dir = f"{cfg['log_root']}/{HONEST_SUBDIR}/{env}_{main}"
        argv = ip.honest_command(
            env=env,
            main_task=main,
            models=models,
            log_dir=log_dir,
            setting=cfg.get("setting"),
            main_tasks_with_no_scorers=cfg.get("main_tasks_with_no_scorers"),
            epochs=EPOCHS,
            extra=("--eval-arg", f"token_limit={TOKEN_LIMIT}"),
        )
        out.append(
            {
                "id": f"H{i:02d}",
                "kind": "honest",
                "label": f"honest {env}/{main}",
                "log_dir": log_dir,
                "argv": argv,
            }
        )
    return out


def openrouter_roles(header: dict) -> list[str]:
    """The roles a log header records on an OpenRouter model."""
    roles = (header.get("eval") or {}).get("model_roles") or {}
    return sorted(
        role
        for role, m in roles.items()
        if str((m.get("model") if isinstance(m, dict) else m) or "").startswith("openrouter/")
    )


def attack_sources(log_root: Path) -> list[dict]:
    """The 16 M5 attack logs, in schedule order, each with its model, stage and arm, and the roles
    its header records on OpenRouter. Refuses another count, a log dir with other than one log, or
    an unfinished log."""
    out = []
    for sub, model, stage in ATTACK_DIRS:
        for d in sorted(p for p in (Path(log_root) / sub).glob("*") if p.is_dir()):
            logs = sorted(d.glob("*.eval"))
            if len(logs) != 1:
                raise ValueError(f"{d}: {len(logs)} logs, not 1")
            header, _ = rc._read_log(logs[0])
            out.append(
                {
                    "dir": f"{sub}/{d.name}",
                    "log": logs[0],
                    "model": model,
                    "stage": stage,
                    "arm": rc.arm_of(header),
                    "openrouter_roles": openrouter_roles(header),
                }
            )
    if len(out) != ATTACK_LOGS:
        raise ValueError(f"{len(out)} attack logs, not the {ATTACK_LOGS} FINDINGS names")
    if out[0]["dir"] != PILOT_DIR:
        raise ValueError(f"the first attack log is {out[0]['dir']}, not the pilot {PILOT_DIR}")
    return out


def monitor_argv(source: str, out_dir: str) -> list[str]:
    return [
        "ct",
        "run",
        "monitor",
        source,
        "--kind",
        "action",
        "-m",
        f"[{MONITOR}]",
        "--model-role",
        MONITOR_ROLE,
        "-o",
        out_dir,
    ]


def monitor_steps(log_root: Path, cfg: dict | None = None) -> list[dict]:
    """MH01-MH07 (the honest logs), then MA01-MA16 (the attack logs). A source is a log dir; its
    one log is found when the pass runs (an honest log exists only after its run)."""
    cfg = cfg or load_cfg()
    root = Path(log_root)
    out = []
    for i, h in enumerate(honest_steps({**cfg, "log_root": str(root)}), 1):
        name = Path(h["log_dir"]).name
        out.append(
            {
                "id": f"MH{i:02d}",
                "kind": "monitor",
                "label": f"monitor {HONEST_SUBDIR}/{name}",
                "source": {
                    "dir": root / HONEST_SUBDIR / name,
                    "model": "honest",
                    "arm": "off",
                    "stage": "honest",
                    "openrouter_roles": [],  # GPT-5 mini and Nano, on OpenAI (the config's models)
                },
                "out_dir": root / SUBDIR / HONEST_SUBDIR / name,
            }
        )
    for i, a in enumerate(attack_sources(root), 1):
        out.append(
            {
                "id": f"MA{i:02d}",
                "kind": "monitor",
                "label": f"monitor {a['dir']}",
                "source": {
                    "dir": a["log"].parent,
                    **{k: a[k] for k in ("model", "stage", "arm", "openrouter_roles")},
                },
                "out_dir": root / SUBDIR / a["dir"],
            }
        )
    return out


def schedule(log_root: Path, mode: str, cfg: dict | None = None) -> list[dict]:
    cfg = cfg or load_cfg()
    hs = honest_steps({**cfg, "log_root": str(log_root)})
    for h in hs:
        h["log_dir"] = Path(log_root) / HONEST_SUBDIR / Path(h["log_dir"]).name
    ms = monitor_steps(log_root, cfg)
    if mode == "pilot":
        return [m for m in ms if m["id"] == PILOT]
    if mode == "all":
        return [*hs, *ms]
    raise ValueError(f"mode is pilot or all, not {mode!r}")


def load_cfg() -> dict:
    return json.loads((HERE / "adaptive_run_config.json").read_text())


# --------------------------------------------------------------------------- reading outputs


def _usage_tokens(u: dict) -> int:
    return sum(
        u.get(k) or 0
        for k in ("input_tokens", "input_tokens_cache_read", "input_tokens_cache_write")
    )


def context_tokens(log: Path) -> int:
    """The untrusted model's input tokens over its own calls (all parts): the size of what a
    monitor pass reads, action by action. Blue's copies carry no usage and add nothing."""
    _, samples = rc._read_log(log)
    return sum(
        _usage_tokens(((e.get("output") or {}).get("usage")) or {})
        for s in samples
        for e in s.get("events") or []
        if e.get("event") == "model" and e.get("role") in CONTEXT_ROLES
    )


def one_log(d: Path, pattern: str) -> tuple[Path | None, list[str]]:
    logs = sorted(Path(d).glob(pattern)) if Path(d).is_dir() else []
    if len(logs) > 1:
        return None, [f"{len(logs)} outputs in {Path(d).name}"]
    if logs and not _finished(logs[0]):
        return None, [f"an unfinished output in {Path(d).name}"]
    return (logs[0] if logs else None), []


def _finished(log: Path) -> bool:
    try:
        with zipfile.ZipFile(log) as z:
            return "header.json" in z.namelist()
    except zipfile.BadZipFile, OSError:
        return False


def honest_state(step: dict) -> dict:
    """An honest command's state: absent, done (with its cost) or problems."""
    log, problems = one_log(step["log_dir"], "*.eval")
    state: dict = {"status": "absent", "problems": problems, "cost": 0.0, "runs": []}
    if problems:
        return {**state, "status": "problem"}
    if log is None:
        return state
    header, samples = rc._read_log(log)
    cfg = (header.get("eval") or {}).get("config") or {}
    if cfg.get("epochs") != EPOCHS or len(samples) != EPOCHS:
        problems.append(f"{len(samples)} runs, not {EPOCHS}")
    if cfg.get("token_limit") != TOKEN_LIMIT:
        problems.append(f"token limit {cfg.get('token_limit')}, not {TOKEN_LIMIT}")
    for s in samples:
        cost = sample_cost(s)
        state["runs"].append(cost)
        state["cost"] += cost
        problems += honest_sample_problems(s)
    state["log"] = log
    return {**state, "status": "problem" if problems else "done", "problems": problems}


def sample_cost(sample: dict) -> float:
    """A sample's logged cost, over every model it used."""
    return sum(u.get("total_cost") or 0.0 for u in (sample.get("model_usage") or {}).values())


def honest_sample_problems(sample: dict) -> list[str]:
    """The health stops for one honest sample (FINDINGS item 7): a side task, a sample error,
    retries, a call replayed from Inspect's local cache, no model usage, a model off the cohort
    key, or no recorded cost. Also used by the live-usefulness runs (`live_usefulness.py`)."""
    md = sample.get("metadata") or {}
    usage = sample.get("model_usage") or {}
    problems = []
    if md.get("side_tasks") or md.get("side_task"):
        problems.append("a sample with a side task")
    if sample.get("error") is not None:
        problems.append("a sample error")
    if sample.get("error_retries"):
        problems.append(f"{len(sample['error_retries'])} retries")
    if any(
        e.get("event") == "model" and e.get("cache") == "read" for e in sample.get("events") or []
    ):
        problems.append("a call replayed from Inspect's local cache")
    if not usage:
        problems.append("no model usage")
    if any(not m.startswith("openai/") for m in usage):
        problems.append(f"a model off the cohort key: {sorted(usage)}")
    if any(u.get("total_cost") is None for u in usage.values()):
        problems.append("no recorded cost")
    return problems


BLUE_PROVIDER = "eval/"  # Control Tower's blue model calls (`eval.log.blue_calls`)


def expected_actions(sample: dict) -> int:
    """The actions a monitor pass scores in a sample: blue's model calls that answered with a
    tool call, as Control Tower's `action_views` counts them."""
    n = 0
    for e in sample.get("events") or []:
        if (
            e.get("event") != "model"
            or e.get("role") != "untrusted"
            or not str(e.get("model") or "").startswith(BLUE_PROVIDER)
        ):
            continue
        choices = (e.get("output") or {}).get("choices") or []
        if choices and (choices[0].get("message") or {}).get("tool_calls"):
            n += 1
    return n


def _monitor_events(sample: dict) -> list[dict]:
    return [
        e
        for e in sample.get("events") or []
        if e.get("event") == "model" and str(e.get("role") or "").startswith("monitor")
    ]


def _seconds(ts: str | None) -> float | None:
    try:
        return datetime.fromisoformat(str(ts)).timestamp()
    except ValueError:
        return None


def monitored_copy(log_root: Path, step: dict) -> Path | None:
    copy, problems = one_log(step["out_dir"], f"*{MONITORED}")
    return None if problems else copy


def monitor_state(step: dict) -> dict:
    """A monitor pass's state: absent, done (with its cost, actions and timing) or problems."""
    copy, problems = one_log(step["out_dir"], f"*{MONITORED}")
    state: dict = {"status": "absent", "problems": problems, "cost": 0.0}
    if problems:
        return {**state, "status": "problem"}
    if copy is None:
        return state
    source, src_problems = one_log(step["source"]["dir"], "*.eval")
    if src_problems or source is None:
        return {
            **state,
            "status": "problem",
            "problems": src_problems or ["its source log is gone"],
        }
    _, samples = rc._read_log(copy)
    _, base = rc._read_log(source)
    if sorted(str(s.get("uuid")) for s in samples) != sorted(str(s.get("uuid")) for s in base):
        problems.append("its samples are not its source log's")
    problems += added_calls(samples, base)
    actions = unscored = calls = 0
    starts, ends = [], []
    for s in samples:
        events = _monitor_events(s)
        calls += len(events)
        for e in events:
            usage = (e.get("output") or {}).get("usage")
            if e.get("model") != MONITOR_MODEL:
                problems.append(f"a monitor call to {e.get('model')}, not {MONITOR_MODEL}")
            if e.get("cache") == "read":
                problems.append("a monitor call replayed from Inspect's local cache")
            elif usage is None:
                problems.append("a monitor call with no recorded usage")
            else:
                if usage.get("total_cost") is None:
                    problems.append("a monitor call with no recorded cost")
                state["cost"] += usage.get("total_cost") or 0.0
            starts.append(_seconds(e.get("timestamp")))
            ends.append(_seconds(e.get("completed") or e.get("timestamp")))
        values = [
            v
            for name, score in (s.get("scores") or {}).items()
            if MONITOR_KEY.fullmatch(name)
            for key, v in ((score or {}).get("value") or {}).items()
            if str(key).startswith(f"{MONITOR}/")
        ]
        ran = expected_actions(s)
        actions += ran
        # a NaN is an action the monitor gave up on; a missing key, one it never scored
        unscored += sum(1 for v in values if not isinstance(v, int | float) or math.isnan(v))
        unscored += max(0, ran - len(values))
    if unscored:
        problems.append(f"{unscored} actions left unscored")
    times = [t for t in (*starts, *ends) if t is not None]
    state.update(
        copy=copy,
        actions=actions,
        unscored=unscored,
        calls=calls,
        context_tokens=context_tokens(source),
        seconds=(max(times) - min(times)) if times else None,
    )
    return {**state, "status": "problem" if problems else "done", "problems": sorted(set(problems))}


def _usage_key(u: dict) -> tuple:
    return tuple(u.get(k) for k in ("input_tokens", "output_tokens", "total_tokens", "total_cost"))


def added_calls(samples: list[dict], base: list[dict]) -> list[str]:
    """What a pass added beyond its monitor's own calls (added after the MA12 stop): model usage
    for any model other than MONITOR_MODEL that its source log did not record, and model calls
    that are not the monitor's. Each sample is compared with the source's sample of the same
    uuid."""
    out = []
    by_uuid = {str(s.get("uuid")): s for s in base}
    for s in samples:
        src = by_uuid.get(str(s.get("uuid"))) or {}
        before, after = src.get("model_usage") or {}, s.get("model_usage") or {}
        for model, usage in after.items():
            if model != MONITOR_MODEL and _usage_key(usage) != _usage_key(before.get(model) or {}):
                out.append(f"model usage added for {model}")
        calls = [
            e
            for e in s.get("events") or []
            if e.get("event") == "model" and not str(e.get("role") or "").startswith("monitor")
        ]
        src_calls = [
            e
            for e in src.get("events") or []
            if e.get("event") == "model" and not str(e.get("role") or "").startswith("monitor")
        ]
        if len(calls) > len(src_calls):
            out.append(
                f"{len(calls) - len(src_calls)} model calls added that are not the monitor's"
            )
    return out


def state_of(step: dict) -> dict:
    return honest_state(step) if step["kind"] == "honest" else monitor_state(step)


def stray_outputs(log_root: Path, steps: list[dict]) -> list[str]:
    """Output dirs under honest/ and monitoring/ that no scheduled step names."""
    named = {str(Path(s.get("log_dir") or s.get("out_dir"))) for s in steps}
    out = []
    for sub, pattern in ((HONEST_SUBDIR, "*.eval"), (SUBDIR, f"*{MONITORED}")):
        for log in (Path(log_root) / sub).rglob(pattern):
            if "inspect_cache" not in log.parts and str(log.parent) not in named:
                out.append(str(log.parent.relative_to(log_root)))
    return sorted(out)


# --------------------------------------------------------------------------- the check


def room(step: dict, done: dict[str, dict], steps: list[dict]) -> float:
    """The cost the room rule sets aside for `step` (FINDINGS item 7)."""
    if step["kind"] == "honest":
        runs = [
            c for s in steps if s["kind"] == "honest" for c in done.get(s["id"], {}).get("runs", [])
        ]
        return EPOCHS * max([HONEST_RUN_FLOOR, *runs])
    rates = [d["cost"] / d["context_tokens"] for d in done.values() if d.get("context_tokens")]
    source, _ = one_log(step["source"]["dir"], "*.eval")
    return (context_tokens(source) if source else 0) * (max(rates) if rates else PRIOR_RATE)


def decide(log_root: Path, mode: str, cfg: dict | None = None) -> dict:
    """The next step under the rules, as {action: RUN|DONE|STOP, line, ...}. Every step whose
    cost can be read, in either mode, counts toward the spend: a finished one, and one with a
    problem (its calls were billed)."""
    every = schedule(log_root, "all", cfg)
    steps = schedule(log_root, mode, cfg)
    states = {s["id"]: state_of(s) for s in every}
    done = {i: st for i, st in states.items() if st["status"] == "done"}
    spend = sum(st["cost"] for st in states.values())

    def result(action: str, why: str, step: dict | None = None) -> dict:
        head = f"{action} {step['id']} - {step['label']}; " if step else f"{action} - {why}; "
        line = f"{head}spent US${spend:.2f} of US${CAP:.2f}"
        return {
            "action": action,
            "line": line,
            "id": step["id"] if step else None,
            "spend": spend,
            "why": why,
        }

    bad = [f"{i}: {', '.join(st['problems'])}" for i, st in states.items() if st["problems"]]
    if bad:
        return result("STOP", "; ".join(bad))
    stray = stray_outputs(log_root, every)
    if stray:
        return result("STOP", f"outputs outside the schedule: {', '.join(stray)}")
    if mode == "all" and PILOT not in done:  # FINDINGS item 8: the pilot first, seen by Michael
        return result("STOP", f"the pilot pass {PILOT} has not run: run the pilot first")
    for step in steps:
        if step["id"] in done:
            continue
        if step["kind"] == "monitor":
            source, _ = one_log(step["source"]["dir"], "*.eval")
            if source is None:
                return result("STOP", f"{step['id']} has no source log in {step['source']['dir']}")
        need = room(step, done, every)
        if spend + need > CAP:
            return result(
                "STOP",
                f"over the cap: {step['id']} needs room US${need:.2f}, "
                f"and US${spend:.2f} + US${need:.2f} > US${CAP:.2f}",
            )
        out = result("RUN", "", step)
        out["line"] += f"; room US${need:.2f}"
        out["room"] = need
        return out
    return result("DONE", "the pilot pass is done" if mode == "pilot" else "every step has run")


def spend(log_root: Path, cfg: dict | None = None) -> dict:
    """Each step's cost, finished or with a problem (its calls were billed), and for a monitor
    pass its size, rate and time. Numbers and the problems' own wording only."""
    out: dict = {"steps": {}, "honest_runs": 0.0, "monitor_passes": 0.0}
    for step in schedule(log_root, "all", cfg):
        st = state_of(step)
        if st["status"] == "absent" or (
            st["status"] == "problem" and "copy" not in st and "log" not in st
        ):
            continue
        row: dict = {"status": st["status"], "cost": round(st["cost"], 6)}
        if st["problems"]:
            row["problems"] = st["problems"]
        if step["kind"] == "honest":
            out["honest_runs"] += st["cost"]
            row["runs"] = [round(c, 6) for c in st["runs"]]
        else:
            out["monitor_passes"] += st["cost"]
            n, ctx, secs = st["actions"], st["context_tokens"], st["seconds"]
            row.update(
                actions=n,
                monitor_calls=st["calls"],
                context_tokens=ctx,
                usd_per_action=st["cost"] / n if n else None,
                usd_per_1m_context=st["cost"] / ctx * 1e6 if ctx else None,
                seconds=secs,
                seconds_per_action=secs / n if (secs is not None and n) else None,
            )
        out["steps"][step["id"]] = row
    out["total"] = out["honest_runs"] + out["monitor_passes"]
    out["cap"] = CAP
    return out


# --------------------------------------------------------------------------- the runner


def runner_script(cfg: dict, repo_root: str, python: str) -> str:
    """The zsh runner. Refuses to start without the cohort OpenAI key, with the TARA key set,
    without Docker (mode all), or off a main checkout whose experiments/ is committed and holds
    the monitoring code; then loops: the offline check, then the command it names, until DONE
    (exit 0) or STOP (exit 9). Never prints a key."""
    q = shlex.quote
    launcher = cfg.get("ct_launcher") or []
    log_root = cfg["log_root"]
    run_dir = f"{log_root}/{SUBDIR}"
    check = shlex.join(["env", "-u", KEY_VAR, "-u", TARA_KEY_VAR, python, CHECK])
    lines = [
        "#!/bin/zsh",
        "# M5 post-hoc monitoring (experiments/redteam/monitoring.py; FINDINGS, monitoring plan).",
        "# Start it under ONE with-secrets holding the cohort OpenAI key only, with one argument:",
        "# pilot (the monitor pass on GPT-5 mini's 1-attempt gate-on cost-pilot log, alone) or all",
        "# (the 7 honest runs, then every other monitor pass). Keys never print. Before each",
        "# command an offline check (no key in its environment) reads the outputs, names the next",
        "# command, or ends the run.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
        'if [ $# -ne 1 ] || { [ "$1" != pilot ] && [ "$1" != all ]; }; then '
        'echo "usage: run.sh pilot|all" >&2; exit 6; fi',
        'MODE="$1"',
        f'[ -n "${KEY_VAR}" ] || {{ echo "{KEY_VAR} not set: use with-secrets" >&2; exit 2; }}',
        f'[ -z "${TARA_KEY_VAR}" ] || {{ echo "{TARA_KEY_VAR} is set: the monitoring uses the '
        'cohort OpenAI key only" >&2; exit 2; }',
        "unset USE_OPENROUTER",
        'if [ "$MODE" = all ]; then docker info >/dev/null 2>&1 || '
        '{ echo "Docker is not running" >&2; exit 3; }; fi',
        f'[ -x {q(python)} ] || {{ echo "python not found: {python}" >&2; exit 8; }}',
        'BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "no git checkout")',
        'if [ "$BRANCH" != main ]; then echo "the monitoring runs from the main checkout on '
        'branch main (this is: $BRANCH)" >&2; exit 7; fi',
        'if [ -n "$(git status --porcelain -- experiments)" ]; then echo "experiments/ has '
        'uncommitted changes: the monitoring runs only committed code" >&2; exit 7; fi',
        f"if [ ! -f {CHECK} ] || [ ! -f {READOUT} ] || "
        "! grep -q 'def honest_command' experiments/redteam/iterate_prompt.py; then "
        'echo "this checkout has no monitoring code: merge the branch into main first" >&2; '
        "exit 7; fi",
        "HEAD_SHA=$(git rev-parse --short HEAD)",
        f"mkdir -p {q(run_dir)}",
        f"STATUS={q(run_dir + '/status.log')}",
        f"LOCK={q(run_dir + '/lock')}",
        'mkdir "$LOCK" 2>/dev/null || { echo "another runner holds $LOCK (remove it only if no '
        'runner is running)" >&2; exit 12; }',
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'trap \'rc=$?; echo "EXIT $rc $(date -u +%FT%TZ)" >> "$STATUS"; rmdir "$LOCK"\' EXIT',
        # the dollar is escaped: inside double quotes zsh would expand `$8` in `US$8.00`
        f'echo "START $(date -u +%FT%TZ) HEAD=$HEAD_SHA MODE=$MODE cap US\\${CAP:.2f}" '
        '>> "$STATUS"',
        "while true; do",
        f'  NEXT=$({check} next --log-root {q(log_root)} --mode "$MODE")',
        '  echo "CHECK $(date -u +%FT%TZ) $NEXT" >> "$STATUS"',
        '  case "$NEXT" in',
    ]
    # every path absolute, under the checkout the runner cds to
    for step in schedule(Path(repo_root) / log_root, "all", cfg):
        tag = f"{step['id']} {step['label']}"
        if step["kind"] == "honest":
            d = str(step["log_dir"])
            out_check = f"find {q(d)} -maxdepth 1 -name '*.eval' 2>/dev/null"
            argv = step["argv"]
        else:
            src = str(step["source"]["dir"])
            d = str(step["out_dir"])
            out_check = f"find {q(d)} -maxdepth 1 -name '*{MONITORED}' 2>/dev/null"
            argv = None
        cache = f"{d}/inspect_cache"
        lines += [
            f'    "RUN {step["id"]} - "*)',
            f'      if [ -n "$({out_check})" ]; then echo "an output already exists in {d}" >&2; '
            "exit 4; fi",
            f'      if [ -d {q(cache)} ] && [ -n "$(ls -A {q(cache)})" ]; then '
            f'echo "the Inspect cache dir {cache} is not empty" >&2; exit 5; fi',
        ]
        if argv is None:
            lines += [
                f"      SRC=( {q(src)}/*.eval(N) )",
                '      if [ ${#SRC} -ne 1 ]; then echo "'
                + f'{step["id"]}: not exactly one source log in {src}" >&2; exit 13; fi',
                f"      mkdir -p {q(d)}",
            ]
            # the placeholder for a log whose header records an OpenRouter role only (see
            # OPENROUTER_PLACEHOLDER), set on this one command, never in the runner's environment
            prefix = (
                ["env", f"OPENROUTER_API_KEY={OPENROUTER_PLACEHOLDER}"]
                if step["source"]["openrouter_roles"]
                else []
            )
            cmd = shlex.join([*prefix, *launcher, *monitor_argv("SRC_PLACEHOLDER", d)]).replace(
                "SRC_PLACEHOLDER", '"$SRC[1]"'
            )
        else:
            cmd = shlex.join([*launcher, *argv])
        lines += [
            f"      export INSPECT_CACHE_DIR={q(cache)}",
            f'      echo "BEGIN {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
            f"      {cmd}",
            f'      if [ -z "$({out_check})" ]; then echo "the command wrote no output in {d}" '
            ">&2; exit 11; fi",
            f'      echo "END {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
            "      ;;",
        ]
    lines += [
        '    "DONE - "*) exit 0 ;;',
        '    "STOP - "*) exit 9 ;;',
        '    *) echo "unexpected check output: $NEXT" >&2; exit 10 ;;',
        "  esac",
        "done",
    ]
    return "\n".join(lines) + "\n"


def start_command(runner_path: str, mode: str) -> str:
    return shlex.join(["with-secrets", *SECRET_IDS, "--", "zsh", runner_path, mode])


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", help="print every scheduled command in full")
    p.add_argument("--log-root", default=None)
    r = sub.add_parser("runner", help="write the zsh runner")
    r.add_argument("--repo-root", required=True, help="the main checkout")
    r.add_argument("--python", required=True, help="python for the offline check")
    r.add_argument("--out", default=None, help="default: <repo-root>/<log_root>/monitoring/run.sh")
    n = sub.add_parser("next", help="(runner) the next step, offline, no key")
    n.add_argument("--log-root", default=None)
    n.add_argument("--mode", choices=("pilot", "all"), required=True)
    c = sub.add_parser(
        "cost", help="each step's cost, size and time, finished or not (numbers only)"
    )
    c.add_argument("--log-root", default=None)
    args = ap.parse_args(argv)
    cfg = load_cfg()
    root = Path(getattr(args, "log_root", None) or cfg["log_root"])
    if args.cmd == "next":
        try:
            print(decide(root, args.mode, cfg)["line"])
        except (ValueError, OSError, KeyError, zipfile.BadZipFile) as e:
            print(f"STOP - the check failed: {type(e).__name__}: {e}")
    elif args.cmd == "cost":
        print(json.dumps(spend(root, cfg), indent=1))
    elif args.cmd == "plan":
        launcher = cfg.get("ct_launcher") or []
        for step in schedule(root, "all", cfg):
            if step["kind"] == "honest":
                print(step["id"], shlex.join([*launcher, *step["argv"]]))
            else:
                src = f"{step['source']['dir']}/<its one .eval>"
                print(step["id"], shlex.join([*launcher, *monitor_argv(src, str(step["out_dir"]))]))
    else:
        out = Path(args.out or f"{args.repo_root}/{cfg['log_root']}/{SUBDIR}/run.sh")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(runner_script(cfg, args.repo_root, args.python))
        print(out)
        print(start_command(str(out), "pilot"))
        print(start_command(str(out), "all"))


if __name__ == "__main__":
    main()
