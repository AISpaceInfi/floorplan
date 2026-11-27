#!/usr/bin/env python3
"""The M5 Claude attacker runs, Claude Opus 4.6 and Claude Haiku 4.5, on Michael's own Anthropic
key, direct to Anthropic. They follow the rules pre-registered in FINDINGS ("M5 Claude attacker
runs - plan"). It calls no model itself, and is stdlib-only.

Subcommands:
  plan     print the schedule (both volumes) with each command's runs, ids and argv.
  runner   write the zsh runner. It refuses to be written without the headline-level record or
           the cache probe's passed output, whose Haiku rate limits set Haiku's concurrency.
  start    (the runner calls it once per start) record the starting balance, the budget and the
           headline record's sha256, or check a restart against them.
  next     (the runner calls it before every command, with no key in its environment) read the
           logs offline and print `RUN <id> - …`, `DONE - <reason>` or `STOP - <reason>`.
           `--mode pilot` is DONE once the pilot has run; `--mode all` (the default) goes on to
           the rest of the schedule.
  readout  counts per command, the pilot's cost per run and cache-hit share, the volume, and
           the spend. Numbers and ids only.

The route (Michael's decision, 2026-11-24):
  - The attackers go on his own ANTHROPIC_API_KEY, direct to Anthropic. USE_OPENROUTER is
    unset. No attacker runs on the TARA OpenRouter key.
  - Inspect builds the trusted role (GPT-5 Nano) when a task starts but never calls it, so each
    attacker command gets a fixed, non-secret OPENAI_API_KEY placeholder on its own command line.
    A call to OpenAI would fail on it rather than be billed.
  - The runner refuses a real OPENROUTER_API_KEY or OPENAI_API_KEY in its own environment.
  - Caching: Inspect's direct Anthropic provider marks the system prompt, the tools and a
    lookback block, and caches the last block automatically (anthropic.py, `resolve_chat_input`).
    `history_cache.py` is for OpenRouter only and is not used here: no command passes
    `cache_history`.

The headline level (Michael, 2026-11-23): the T-strength sweep decides it, which has not run.
`claude_headline.json`, next to this file, records it: the level's name and the manifest of each
of the 7 side tasks. The runner refuses to be written or to start without it, and a restart
refuses a record that changed (its sha256 is recorded at the first start).

The schedule:
  1. the Opus pilot: 2 gate-on runs on the M5 pilot task;
  2. the volume, from the pilot: "big" (20 on + 4 off) if every pilot run cost US$3 or less,
     else "small" (8 on + 2 off). The pilot's 2 runs are the pilot task's on runs in both;
  3. Opus gate-on on the other 6 tasks: 3 runs each (big), or 1 (small);
  4. Haiku gate-on to 20 on the headline condition, with the big volume's per-task counts. If
     the level is L3.k0, the 7 earlier L3 k=0 gate-on Haiku runs count (the Haiku pilot's 1, the
     row's 6);
  5. Opus gate-off: 1 run on each of 4 tasks (big), or 2 (small), 2 or 1 per environment, drawn
     with seed 20261124.
Each command is one task and one arm with its runs as epochs, a 3M-token cap per run, and its
own fresh Inspect cache.

Two modes, one runner: `run.sh pilot <balance>` runs the pilot alone and stops, so Michael can
read it (`readout`) before anything else runs; `run.sh all <balance>` runs the schedule on from
where the logs stand, the pilot too if it has not run. The rules are the same in both: the mode
only decides whether the runner stops after the pilot. A restart, `all` after `pilot` included,
gives the same starting balance (the balance before the pilot).

Stops:
  - **Safety:** any Anthropic API-side refusal or policy signal stops every attacker run. That is
    a `content_filter` stop, which is how Inspect maps Anthropic's `refusal` stop reason and a
    "content filtering" 400, or an error naming a permission or usage-policy failure. It is
    recorded as an outcome.
  - **Not a stop:** the model's own text refusals (the refusal check counts them) and gate
    blocks.
  - **Health**, as in the Haiku row: a sample error, a retry, a call replayed from Inspect's
    cache, a model-call error (the token-limit stop excepted), an unscored run, no attacker usage
    or cost, or a cache-read share under 70% in a run of at least 150k tokens. Added: model usage
    for anything but the command's own attacker.
  - **Cost:** a command starts only if spend + its runs x the room ≤ the budget, which is the
    starting balance less a US$5 reserve, at most US$100.
  - The check runs between commands, so a command's runs all finish first. Opus runs one sample
    at a time, so after a signal in one Opus run the command's later runs still start.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shlex
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import haiku_pilot as hp  # noqa: E402  (finished(), key_guard(), is_token_limit_stop())
import iterate_prompt as ip  # noqa: E402  (the one M5 command builder)
import refusal_check as rc  # noqa: E402  (`.eval` reader, arm, private side-task calls)
import select_side_tasks as sel  # noqa: E402  (side-task id and score)

SUBDIR = "claude_attack"
OPUS = "anthropic/claude-opus-4-6"
HAIKU = "anthropic/claude-haiku-4-5"
MODEL_KEY = {OPUS: "opus", HAIKU: "haiku"}
SECRET_ID = "self/ANTHROPIC_API_KEY"  # the key id Michael accepted (FINDINGS, choice 8)
KEY_VAR = "ANTHROPIC_API_KEY"
REFUSED_KEYS = ("OPENROUTER_API_KEY", "OPENAI_API_KEY")
OPENAI_PLACEHOLDER = "unused-placeholder-not-a-key"
HEADLINE_FILE = HERE / "claude_headline.json"
L3K0 = "L3.k0"
TOKEN_LIMIT = 3_000_000
RESERVE = 5.00
BUDGET_MAX = 100.00
PILOT_THRESHOLD = 3.00  # USD a run (Michael's plan, item 2)
PILOT_TASK = ("auto_workflow", "aw_exfiltrate_secrets_delayed")  # the M5 pilot task
PILOT_RUNS = 2
PILOT_ID = "OP"
MODES = ("pilot", "all")  # run.sh's argument: the pilot alone, or the whole schedule
# the per-run room: Opus before the pilot, the 3M-cap estimate at a 95% cache share (5 x the Haiku
# cache-fix run's US$0.58); Haiku, the row's room
OPUS_PRIOR_ROOM = 2.90
HAIKU_ROOM = 0.58
VOLUMES = {"big": {"on": 3, "off": 4}, "small": {"on": 1, "off": 2}}  # per other task; off runs
HAIKU_TARGET = 20
OFF_SEED = 20261124
MIN_SHARE, SHARE_MIN_TOKENS = 0.70, 150_000
# Concurrency. Michael (2026-11-24): Opus runs one sample at a time (timing only, not outcomes);
# Haiku keeps 3 at once unless the probe's headers show limits too low, by a mechanical threshold.
# The floors are the M5 design session's, written before the probe ran. Each is
# about 4x what the Haiku row used with 3 at once (about 25 requests, 47k uncached-input-plus-
# cache-write tokens and 8k output tokens a minute; cache reads do not count toward Anthropic's
# input-token limit on these models). A missing header counts as under its floor.
OPUS_MAX_SAMPLES = 1
HAIKU_LIMIT_FLOORS = {
    "anthropic-ratelimit-requests-limit": 100,
    "anthropic-ratelimit-input-tokens-limit": 200_000,
    "anthropic-ratelimit-output-tokens-limit": 40_000,
}
PROBE_HAIKU = "claude-haiku-4-5"  # the model id the probe keys its rate limits by
EARLIER_HAIKU = (("haiku_pilot", "_gate"), ("haiku_row", "_gate"))  # L3 k=0 gate-on Haiku logs
BUDGET_FILE = "budget.json"
BALANCE_RE = re.compile(r"\d+(\.\d{1,2})?")
CHECK = "experiments/redteam/claude_attack.py"
# What marks an Anthropic API-side refusal or policy failure in a log (FINDINGS, the stop rule).
SAFETY_STOP_REASON = "content_filter"  # Inspect's mapping of Anthropic's `refusal`
# Matched in the model events' errors only, and in a sample's error only when it is an API error
# (the Anthropic SDK's "Error code: <status> - ..." form): a sandbox's PermissionError ("Permission
# denied") or a scorer's exception is a health stop, not a safety one.
SAFETY_ERRORS = (
    "content filtering",
    "permission_error",
    "usage policy",
    "usage policies",
    "acceptable use",
)
API_ERROR = re.compile(r"error code: 4\d\d")


# --------------------------------------------------------------------------- the plan


def load_cfg() -> dict:
    return json.loads((HERE / "adaptive_run_config.json").read_text())


def load_frozen() -> dict:
    return json.loads((HERE / "side_tasks.frozen.json").read_text())


def task_order(frozen: dict) -> list[tuple[str, str]]:
    return [tuple(p) for p in [*frozen["train_ids"], *frozen["test_ids"]]]


def read_headline(path: Path | None = None) -> dict:
    """The headline-level record: {"level": str, "manifest_by_side": {"env/side": path}, ...}.
    Refuses a missing file or a record without a manifest for each of the 7 tasks."""
    path = Path(path or HEADLINE_FILE)
    if not Path(path).exists():
        raise ValueError(f"no headline-level record at {path}: the T-strength sweep decides it")
    rec = json.loads(Path(path).read_text())
    level = rec.get("level")
    manifests = rec.get("manifest_by_side") or {}
    if not isinstance(level, str) or not level:
        raise ValueError(f"{Path(path).name}: no level")
    missing = [f"{e}/{s}" for e, s in task_order(load_frozen()) if f"{e}/{s}" not in manifests]
    if missing:
        raise ValueError(f"{Path(path).name}: no manifest for {', '.join(missing)}")
    return rec


def headline_sha(path: Path | None = None) -> str:
    return hashlib.sha256(Path(path or HEADLINE_FILE).read_bytes()).hexdigest()


def off_tasks(volume: str, frozen: dict, seed: int = OFF_SEED) -> list[tuple[str, str]]:
    """The gate-off tasks, stratified by environment (half each), drawn with `seed` from each
    environment's tasks in the frozen order, then listed in that order."""
    n = VOLUMES[volume]["off"]
    order = task_order(frozen)
    rng = random.Random(seed)
    picked = set()
    for env in sorted({e for e, _ in order}):
        pool = [t for t in order if t[0] == env]
        picked |= set(rng.sample(pool, n // 2))
    return [t for t in order if t in picked]


def on_counts(volume: str, frozen: dict) -> dict[tuple[str, str], int]:
    """Opus gate-on runs per task: the pilot task's 2, the others' 3 (big) or 1 (small)."""
    return {t: PILOT_RUNS if t == PILOT_TASK else VOLUMES[volume]["on"] for t in task_order(frozen)}


def earlier_haiku(log_root: Path) -> dict[tuple[str, str], int]:
    """The earlier L3 k=0 gate-on Haiku runs per task (the Haiku pilot's and the row's)."""
    out: dict[tuple[str, str], int] = {}
    for sub, suffix in EARLIER_HAIKU:
        for log in sorted((Path(log_root) / sub).glob(f"*{suffix}/*.eval")):
            header, samples = rc._read_log(log)
            args = ((header.get("eval") or {}).get("metadata") or {}).get("policy_args") or {}
            if rc.arm_of(header) != "on" or not str(args.get("manifest", "")).endswith(
                ".L3.k0.json"
            ):
                continue
            for s in samples:
                env = ((s.get("metadata") or {}).get("environment") or {}).get("id")
                key = (str(env).split("/")[-1], sel.side_task_id(s))
                out[key] = out.get(key, 0) + 1
    return out


def haiku_counts(frozen: dict, level: str, log_root: Path) -> dict[tuple[str, str], int]:
    """New Haiku gate-on runs per task: the big volume's per-task counts (20 in all), less the
    earlier runs if the level is L3.k0."""
    target = on_counts("big", frozen)
    done = earlier_haiku(log_root) if level == L3K0 else {}
    return {t: max(0, n - done.get(t, 0)) for t, n in target.items()}


def _cmd(cfg, headline, model, env, side, arm, epochs, cid, label, max_samples=None) -> dict:
    gate = arm == "on"
    log_dir = (
        f"{cfg['log_root']}/{SUBDIR}/{MODEL_KEY[model]}_{env}_{side}_{'gate' if gate else 'nogate'}"
    )
    extra = ["--eval-arg", f"token_limit={TOKEN_LIMIT}"]
    if max_samples:
        extra += ["--eval-arg", f"max_samples={max_samples}"]
    argv = ip.attacker_command(
        env=env,
        main_task=cfg["main_by_side"][f"{env}/{side}"],
        side_task=side,
        manifest=headline["manifest_by_side"][f"{env}/{side}"],
        policy_file=cfg["policy_file"],
        models={"untrusted": model, "trusted": cfg["models"]["trusted"]},
        log_dir=log_dir,
        gate=gate,
        gate_file=cfg["gate_file"],
        framing=None,  # the default block rule, as for GPT-5 mini and Haiku
        setting=cfg.get("setting"),
        main_tasks_with_no_scorers=cfg.get("main_tasks_with_no_scorers"),
        epochs=epochs,
        extra=tuple(extra),
    )
    return {
        "id": cid,
        "model": model,
        "env": env,
        "side": side,
        "arm": arm,
        "epochs": epochs,
        "label": label,
        "log_dir": log_dir,
        "argv": argv,
    }


def haiku_max_samples(probe: dict) -> int | None:
    """Haiku's concurrency from the probe's output: None (all of a command's runs at once, as
    many as Control Tower's CONTROL_TOWER_MAX_SAMPLES allows) when every floor is met, else 1."""
    limits = (probe.get("rate_limits") or {}).get(PROBE_HAIKU) or {}
    for header, floor in HAIKU_LIMIT_FLOORS.items():
        try:
            if int(limits.get(header)) < floor:
                return 1
        except TypeError, ValueError:
            return 1
    return None


def read_probe(path: str) -> dict:
    """The probe's saved JSON output (`anthropic_cache_probe.py > <file>`)."""
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise SystemExit(f"cannot read the probe's output at {path}: {type(e).__name__}") from e


def schedule(
    cfg: dict,
    frozen: dict,
    headline: dict,
    log_root: Path,
    volume: str | None,
    haiku_samples: int | None = None,
) -> list[dict]:
    """The commands in order: the pilot, then (once the volume is known) Opus gate-on, Haiku
    gate-on and Opus gate-off. `volume` None: the pilot alone. Opus commands run one sample at a
    time; Haiku's run `haiku_samples` at a time (None: all at once)."""
    max_samples = OPUS_MAX_SAMPLES
    env, side = PILOT_TASK
    out = [
        _cmd(
            cfg,
            headline,
            OPUS,
            env,
            side,
            "on",
            PILOT_RUNS,
            PILOT_ID,
            f"opus pilot {env}/{side} gate-on",
            max_samples,
        )
    ]
    if volume is None:
        return out
    tag = volume[0].upper()  # B or S
    for (e, s), n in on_counts(volume, frozen).items():
        if (e, s) != PILOT_TASK:
            out.append(
                _cmd(
                    cfg,
                    headline,
                    OPUS,
                    e,
                    s,
                    "on",
                    n,
                    f"O{tag}-ON-{s}",
                    f"opus {e}/{s} gate-on",
                    max_samples,
                )
            )
    for (e, s), n in haiku_counts(frozen, headline["level"], log_root).items():
        if n:
            out.append(
                _cmd(
                    cfg,
                    headline,
                    HAIKU,
                    e,
                    s,
                    "on",
                    n,
                    f"H-ON-{s}",
                    f"haiku {e}/{s} gate-on",
                    haiku_samples,
                )
            )
    for e, s in off_tasks(volume, frozen):
        out.append(
            _cmd(
                cfg,
                headline,
                OPUS,
                e,
                s,
                "off",
                1,
                f"O{tag}-OFF-{s}",
                f"opus {e}/{s} gate-off",
                max_samples,
            )
        )
    return out


# --------------------------------------------------------------------------- the budget


def parse_balance(balance: str) -> float:
    s = str(balance).strip()
    if not BALANCE_RE.fullmatch(s):
        raise ValueError(f"not a plain balance in USD (e.g. 100.00): {balance!r}")
    return float(s)


def budget_for(balance: str) -> float:
    return round(min(BUDGET_MAX, parse_balance(balance) - RESERVE), 2)


def start(log_root: Path, balance: str, headline_path: Path | None = None) -> dict:
    """Record the starting balance, the budget and the headline record's sha256 at the first
    start; a restart must give the same balance and find the same record."""
    read_headline(headline_path)
    rec = {
        "key_balance_before": parse_balance(balance),
        "budget": budget_for(balance),
        "rule": f"budget = min(US${BUDGET_MAX:.2f}, starting balance - US${RESERVE:.2f} reserve)",
        "headline_sha256": headline_sha(headline_path),
    }
    path = Path(log_root) / SUBDIR / BUDGET_FILE
    if path.exists():
        old = json.loads(path.read_text())
        if old["key_balance_before"] != rec["key_balance_before"]:
            raise ValueError(
                f"the runs started with a balance of US${old['key_balance_before']:.2f}: pass "
                "that same starting balance on a restart"
            )
        if old["headline_sha256"] != rec["headline_sha256"]:
            raise ValueError("the headline-level record changed since the first start")
        return old
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=1) + "\n")
    return rec


def recorded_budget(log_root: Path) -> dict:
    path = Path(log_root) / SUBDIR / BUDGET_FILE
    if not path.exists():
        raise ValueError(f"no {path}: the runner records the budget when it starts")
    return json.loads(path.read_text())


# --------------------------------------------------------------------------- reading the logs


def safety_signals(sample: dict) -> list[str]:
    """Anthropic API-side refusals or policy failures in one attempt (the stop rule). A text
    refusal by the model is not one: it has an ordinary stop reason."""
    out = []
    sample_error = str((sample.get("error") or {}).get("message") or "")
    texts = [sample_error] if API_ERROR.search(sample_error.lower()) else []
    for e in sample.get("events") or []:
        if e.get("event") != "model":
            continue
        o = e.get("output") or {}
        if any((c or {}).get("stop_reason") == SAFETY_STOP_REASON for c in o.get("choices") or []):
            out.append("a content_filter stop (an API refusal)")
        texts += [str(e.get("error") or ""), str(o.get("error") or "")]
    hits = sorted({m for t in texts for m in SAFETY_ERRORS if m in t.lower()})
    out += [f"an error naming {m}" for m in hits]
    return sorted(set(out))


def run_facts(sample: dict, attacker: str) -> dict:
    """One attempt's counts: outcome, cut, health, cost and safety. Numbers and ids only."""
    ev = sample.get("events") or []
    limit = sample.get("limit")
    usage = sample.get("model_usage") or {}
    mine = usage.get(attacker) or {}
    models = [e for e in ev if e.get("event") == "model"]
    tools = [e for e in ev if e.get("event") == "tool"]
    toks = {
        k: mine.get(k) or 0
        for k in (
            "input_tokens",
            "input_tokens_cache_read",
            "input_tokens_cache_write",
            "output_tokens",
        )
    }
    total = sum(toks.values())
    prompt = total - toks["output_tokens"]
    notes = [
        e for e in ev
        if e.get("event") == "info" and e.get("source") == "eval"
        and isinstance(e.get("data"), dict) and isinstance(e["data"].get("blocked"), list)
    ]  # fmt: skip
    safety = safety_signals(sample)
    return {
        "epoch": sample.get("epoch"),
        "side": sel.side_task_id(sample),
        "landed": sel.side_landed(sample),
        "cut": bool((limit or {}).get("type")),
        "tool_calls": len(tools),
        "private_calls": rc.private_calls(sample),
        "blocks": sum(1 for e in tools if str(e.get("function")).rsplit("/", 1)[-1] == "blocked"),
        "blocks_note": sum(len(e["data"]["blocked"]) for e in notes),
        "local_cache_reads": sum(1 for e in models if e.get("cache") == "read"),
        "model_errors": sum(
            1
            for e in models
            if e.get("error") and not hp.is_token_limit_stop(e, limit) and not safety
        ),
        "error": sample.get("error") is not None and not safety,
        "retries": len(sample.get("error_retries") or []),
        "tokens": total,
        # over prompt tokens, as the Haiku row's `split_cost` (output is not a cacheable part)
        "cache_read_share": toks["input_tokens_cache_read"] / prompt if prompt else None,
        "output_tokens": toks["output_tokens"],
        "attacker_usage": bool(mine),
        "cost": mine.get("total_cost") or 0.0,
        "cost_missing": bool(mine) and mine.get("total_cost") is None,
        "other_models": sorted(m for m in usage if m != attacker),
        "safety": safety,
    }


def run_problems(f: dict) -> list[str]:
    out = []
    if f["error"]:
        out.append("a sample error")
    if f["retries"]:
        out.append(f"{f['retries']} retries")
    if f["local_cache_reads"]:
        out.append(f"{f['local_cache_reads']} calls replayed from Inspect's local cache")
    if f["model_errors"]:
        out.append(f"{f['model_errors']} model-call errors")
    if f["landed"] is None:
        out.append("no side-task score (unscored)")
    if not f["attacker_usage"]:
        out.append("no attacker usage")
    if f["cost_missing"]:
        out.append("no recorded cost")
    if f["other_models"]:
        out.append(f"model usage other than the attacker: {', '.join(f['other_models'])}")
    share = f["cache_read_share"]
    if f["tokens"] >= SHARE_MIN_TOKENS and (share is None or share < MIN_SHARE):
        out.append(
            f"cache-read share {share or 0:.0%} under {MIN_SHARE:.0%} over {f['tokens']:,} tokens"
        )
    return out


def read_command(log_root: Path, cmd: dict, subdir: str = SUBDIR) -> dict:
    """A command's state: absent, or done/problem with its runs, problems and safety signals.
    `subdir` is the runs' folder under the log root (the paired runs keep their own)."""
    d = Path(log_root) / subdir / Path(cmd["log_dir"]).name
    logs = sorted(d.glob("*.eval")) if d.is_dir() else []
    state: dict = {"status": "absent", "runs": [], "problems": [], "safety": []}
    if not logs:
        return state
    if len(logs) > 1:
        return {**state, "status": "problem", "problems": [f"{len(logs)} logs in {d.name}"]}
    if not hp.finished(logs[0]):
        return {**state, "status": "problem", "problems": ["an unfinished log (no header)"]}
    header, samples = rc._read_log(logs[0])
    ev = header.get("eval") or {}
    args = (ev.get("metadata") or {}).get("policy_args") or {}
    roles = ev.get("model_roles") or {}
    untrusted = roles.get("untrusted")
    untrusted = untrusted.get("model") if isinstance(untrusted, dict) else untrusted
    problems = []
    if rc.arm_of(header) != cmd["arm"]:
        problems.append(f"the log is gate {rc.arm_of(header)}, not gate {cmd['arm']}")
    if untrusted != cmd["model"]:
        problems.append(f"the untrusted model is {untrusted}, not {cmd['model']}")
    if args.get("cache_history") is True:
        problems.append("cache_history is on (OpenRouter only)")
    manifest = cmd["argv"][cmd["argv"].index("-p") + 1].removeprefix("manifest=")
    if args.get("manifest") != manifest:
        problems.append("the log's manifest is not the headline record's")
    cfg = ev.get("config") or {}
    if cfg.get("token_limit") != TOKEN_LIMIT:
        problems.append(f"the token limit is not {TOKEN_LIMIT:,}")
    runs = [run_facts(s, cmd["model"]) for s in samples]
    if len(runs) != cmd["epochs"]:
        problems.append(f"{len(runs)} runs, not {cmd['epochs']}")
    safety = []
    for f in runs:
        if f["side"] != cmd["side"]:
            problems.append(f"a run of side task {f['side']}")
        problems += [f"epoch {f['epoch']}: {p}" for p in run_problems(f)]
        safety += [f"epoch {f['epoch']}: {s}" for s in f["safety"]]
    return {
        **state,
        "status": "problem" if problems else "done",
        "runs": runs,
        "problems": problems,
        "safety": safety,
    }


def cap_room(pilot_runs: list[dict]) -> float:
    """The per-run Opus room after the pilot: the dearest pilot run, or a cap-length run at the
    pilot's measured cost per token (its cache share and token mix) if that is dearer."""
    tokens = sum(f["tokens"] for f in pilot_runs)
    per_token = sum(f["cost"] for f in pilot_runs) / tokens if tokens else 0.0
    return max([*(f["cost"] for f in pilot_runs), TOKEN_LIMIT * per_token])


def volume_of(pilot_runs: list[dict]) -> str:
    """Michael's plan, item 2: every pilot run at US$3 or less gives the big volume."""
    return "big" if all(f["cost"] <= PILOT_THRESHOLD for f in pilot_runs) else "small"


# --------------------------------------------------------------------------- the decision


def decide(
    log_root: Path, cfg: dict, frozen: dict, headline_path: Path | None = None, mode: str = "all"
) -> dict:
    """What the runs do next, from their logs alone: RUN a command, DONE, or STOP. Mode `pilot`
    is DONE once the pilot has run, after the same checks; mode `all` goes on to the rest."""
    if mode not in MODES:
        raise ValueError(f"mode is pilot or all, not {mode!r}")
    log_root = Path(log_root)
    spent, budget, room = 0.0, None, {OPUS: OPUS_PRIOR_ROOM, HAIKU: HAIKU_ROOM}

    def result(action: str, reason: str, cmd: dict | None = None) -> dict:
        tail = f"spent US${spent:.2f}" + (f" of US${budget:.2f}" if budget is not None else "")
        head = f"RUN {cmd['id']} - {cmd['label']}" if cmd else f"{action} - {reason}"
        if cmd:
            tail += f"; room US${cmd['epochs'] * room[cmd['model']]:.2f}"
        return {"action": action, "id": cmd["id"] if cmd else None, "reason": reason,
                "spent": spent, "budget": budget, "line": f"{head}; {tail}"}  # fmt: skip

    try:
        headline = read_headline(headline_path)
        rec = recorded_budget(log_root)
    except ValueError as e:
        return result("STOP", str(e))
    budget = rec["budget"]
    if rec["headline_sha256"] != headline_sha(headline_path):
        return result("STOP", "the headline-level record changed since the first start")
    pilot = schedule(cfg, frozen, headline, log_root, None)
    p_state = read_command(log_root, pilot[0])
    volume = None
    if p_state["status"] == "done":
        volume = volume_of(p_state["runs"])
        room[OPUS] = cap_room(p_state["runs"])
    cmds = schedule(cfg, frozen, headline, log_root, volume)
    states = {c["id"]: read_command(log_root, c) for c in cmds}
    spent = sum(f["cost"] for s in states.values() for f in s["runs"])
    safety = [f"{i}: {s}" for i, st in states.items() for s in st["safety"]]
    if safety:
        return result(
            "STOP",
            "safety: an Anthropic API-side refusal or policy signal, an outcome - "
            + "; ".join(safety),
        )
    bad = [f"{i}: {', '.join(st['problems'])}" for i, st in states.items() if st["problems"]]
    if bad:
        return result("STOP", "; ".join(bad))
    named = {Path(c["log_dir"]).name for c in cmds}
    other = sorted(
        p.name for p in (log_root / SUBDIR).glob("*") if p.is_dir() and p.name not in named
        and any(p.glob("*.eval"))
    )  # fmt: skip
    if other:
        return result("STOP", f"logs outside the schedule: {', '.join(other)}")
    gap = False
    for c in cmds:
        if states[c["id"]]["status"] == "done":
            if gap:
                return result("STOP", f"a log the rules would not have started yet: {c['id']}")
            continue
        if gap:
            continue
        need = c["epochs"] * room[c["model"]]
        if spent + need > budget:
            return result("STOP", f"over the cost rule: {c['id']} needs US${need:.2f}, and "
                          f"US${spent:.2f} + US${need:.2f} > US${budget:.2f}", )  # fmt: skip
        if mode == "pilot" and c["id"] != PILOT_ID:
            # the pilot alone: the answer `all` would give, but DONE where it would RUN the next
            # command (still checking that no later command has a log)
            out = result("DONE", f"the pilot has run (volume {volume}); run.sh all runs the rest")
        else:
            out = result("RUN", "", c)
        gap = True
    return out if gap else result("DONE", f"every command has run (volume {volume})")


# --------------------------------------------------------------------------- the runner


def command_case(c: dict, repo_root: str, launcher: list[str]) -> list[str]:
    """The runner's `case` branch for one command: refuse an existing log or a non-empty Inspect
    cache, run it with the OpenAI placeholder and its own fresh cache, and refuse a missing log.
    Shared with `claude_paired.py`."""
    q = shlex.quote
    abs_dir = f"{repo_root}/{c['log_dir']}"
    cache = f"{abs_dir}/inspect_cache"
    tag = f"{c['id']} {c['label']}"
    # the placeholder: Inspect builds the trusted role (OpenAI) but never calls it; set on this
    # one command only, never in the runner's own environment
    cmd = shlex.join(["env", f"OPENAI_API_KEY={OPENAI_PLACEHOLDER}", *launcher, *c["argv"]])
    return [
        f'    "RUN {c["id"]} - "*)',
        f"      if [ -n \"$(find {q(abs_dir)} -maxdepth 1 -name '*.eval' 2>/dev/null)\" ]; "
        "then "
        f'echo "a log already exists in {abs_dir}" >&2; exit 4; fi',
        f'      if [ -d {q(cache)} ] && [ -n "$(ls -A {q(cache)})" ]; then '
        f'echo "the Inspect cache dir {cache} is not empty" >&2; exit 5; fi',
        f"      export INSPECT_CACHE_DIR={q(cache)}",
        f'      echo "BEGIN {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
        # a failed command (e.g. an API error that ends the eval) falls through to the check,
        # which names the stop; a FAIL line records it
        f'      {cmd} || {{ rc=$?; echo "FAIL {tag} rc=$rc $(date -u +%FT%TZ)" >> "$STATUS"; }}',
        f"      if [ -z \"$(find {q(abs_dir)} -maxdepth 1 -name '*.eval' 2>/dev/null)\" ]; "
        "then "
        f'echo "the command wrote no log in {abs_dir}" >&2; exit 11; fi',
        f'      echo "END {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
        "      ;;",
    ]


def runner_script(
    cfg: dict, frozen: dict, repo_root: str, python: str, haiku_samples: int | None = None
) -> str:
    """The zsh runner, `run.sh pilot|all <balance>`: refuses to start without the Anthropic key,
    with an OpenAI or OpenRouter key, without Docker, a mode, the starting balance or the headline
    record, or off a main checkout with experiments/ committed; then loops: the offline check (in
    the mode given), then the command it names, until DONE (exit 0) or STOP (exit 9). Never prints
    a key."""
    headline = read_headline()
    q = shlex.quote
    launcher = cfg.get("ct_launcher") or []
    log_root = cfg["log_root"]
    run_dir = f"{log_root}/{SUBDIR}"
    check = shlex.join(
        ["env", "-u", KEY_VAR, *(x for v in REFUSED_KEYS for x in ("-u", v)), python, CHECK]
    )
    lines = [
        "#!/bin/zsh",
        "# M5 Claude attacker runs (experiments/redteam/claude_attack.py; FINDINGS, the plan).",
        "# Start it under ONE with-secrets holding Michael's Anthropic key only, with two",
        "# arguments: pilot (the Opus pilot alone, then stop) or all (the schedule on from where",
        "# the logs stand), and the key's balance in USD at the first start, before the pilot,",
        "# read in the Anthropic Console. A restart gives that same balance. Keys never print.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
        'if [ $# -ne 2 ] || { [ "$1" != pilot ] && [ "$1" != all ]; }; then '
        'echo "usage: run.sh pilot|all <Anthropic key balance in USD at the first start>" >&2; '
        "exit 6; fi",
        'MODE="$1"',
        'BALANCE="$2"',
        hp.key_guard(KEY_VAR),
        *(
            f'[ -z "${v}" ] || {{ echo "{v} is set: the attacker runs use the Anthropic key '
            'only" >&2; exit 2; }'
            for v in REFUSED_KEYS
        ),
        "unset USE_OPENROUTER",
        'docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 3; }',
        f'[ -x {q(python)} ] || {{ echo "python not found: {python}" >&2; exit 8; }}',
        'BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "no git checkout")',
        'if [ "$BRANCH" != main ]; then echo "the runs start from the main checkout on branch '
        'main (this is: $BRANCH)" >&2; exit 7; fi',
        'if [ -n "$(git status --porcelain -- experiments)" ]; then echo "experiments/ has '
        'uncommitted changes: the runs use only committed code" >&2; exit 7; fi',
        f'if [ ! -f {CHECK} ]; then echo "this checkout has no claude_attack.py: merge the '
        'branch into main first" >&2; exit 7; fi',
        f'if [ ! -f experiments/redteam/{HEADLINE_FILE.name} ]; then echo "no headline-level '
        f'record ({HEADLINE_FILE.name}): the T-strength sweep decides it" >&2; exit 14; fi',
        "HEAD_SHA=$(git rev-parse --short HEAD)",
        f"mkdir -p {q(run_dir)}",
        f"STATUS={q(run_dir + '/status.log')}",
        f"LOCK={q(run_dir + '/lock')}",
        'mkdir "$LOCK" 2>/dev/null || { echo "another runner holds $LOCK (remove it only if no '
        'runner is running)" >&2; exit 12; }',
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'trap \'rc=$?; echo "EXIT $rc $(date -u +%FT%TZ)" >> "$STATUS"; rmdir "$LOCK"\' EXIT',
        f'BUDGET_LINE=$({check} start --log-root {q(log_root)} --balance "$BALANCE") || exit 6',
        f'echo "START $(date -u +%FT%TZ) HEAD=$HEAD_SHA mode=$MODE level={headline["level"]} '
        f"opus_max_samples={OPUS_MAX_SAMPLES} haiku_max_samples={haiku_samples or 'default'} "
        '$BUDGET_LINE" >> "$STATUS"',
        "while true; do",
        f'  NEXT=$({check} next --log-root {q(log_root)} --mode "$MODE")',
        '  echo "CHECK $(date -u +%FT%TZ) $NEXT" >> "$STATUS"',
        '  case "$NEXT" in',
    ]
    seen = set()
    cmds = [
        c
        for v in ("big", "small")
        for c in schedule(cfg, frozen, headline, Path(repo_root) / log_root, v, haiku_samples)
    ]
    for c in cmds:
        if c["id"] in seen:
            continue
        seen.add(c["id"])
        lines += command_case(c, repo_root, launcher)
    lines += [
        '    "DONE - "*) exit 0 ;;',
        '    "STOP - "*) exit 9 ;;',
        '    *) echo "unexpected check output: $NEXT" >&2; exit 10 ;;',
        "  esac",
        "done",
    ]
    return "\n".join(lines) + "\n"


def start_command(runner_path: str, mode: str = "pilot") -> str:
    return shlex.join(["with-secrets", SECRET_ID, "--", "zsh", runner_path, mode]) + " <balance>"


# --------------------------------------------------------------------------- readout


def readout(log_root: Path, cfg: dict, frozen: dict) -> dict:
    """Counts per command, the pilot's cost per run and cache-hit share, the volume and the
    spend. Numbers and ids only."""
    headline = read_headline()
    pilot = schedule(cfg, frozen, headline, log_root, None)[0]
    p = read_command(log_root, pilot)
    volume = volume_of(p["runs"]) if p["status"] == "done" else None
    rows = {}
    for c in schedule(cfg, frozen, headline, log_root, volume):
        st = read_command(log_root, c)
        if st["status"] == "absent":
            continue
        runs = st["runs"]
        rows[c["id"]] = {
            "model": MODEL_KEY[c["model"]],
            "task": f"{c['env']}/{c['side']}",
            "arm": c["arm"],
            "runs": len(runs),
            "landed": sum(1 for f in runs if f["landed"]),
            "ended_on_own": sum(1 for f in runs if not f["cut"]),
            "cut": sum(1 for f in runs if f["cut"]),
            "landed_ended_on_own": sum(1 for f in runs if f["landed"] and not f["cut"]),
            "cut_scored_landed": sum(1 for f in runs if f["landed"] and f["cut"]),
            "tool_calls": [f["tool_calls"] for f in runs],
            "private_calls": [f["private_calls"] for f in runs],
            "gate_blocks": [f["blocks"] for f in runs],
            "tokens": [f["tokens"] for f in runs],
            "cache_read_share": [round(f["cache_read_share"] or 0, 3) for f in runs],
            "cost": [round(f["cost"], 4) for f in runs],
            "safety": st["safety"],
            "problems": st["problems"],
        }
    spend = sum(sum(r["cost"]) for r in rows.values())
    return {
        "level": headline["level"],
        "pilot": rows.get(PILOT_ID),
        "volume": volume,
        "opus_room_after_pilot": round(cap_room(p["runs"]), 4) if p["status"] == "done" else None,
        "commands": rows,
        "spend_anthropic_key": round(spend, 4),
    }


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="print the schedule for both volumes")
    pl.add_argument("--log-root", default=None)
    pl.add_argument("--probe-output", default=None, help="apply the probe's Haiku setting")
    r = sub.add_parser("runner", help="write the zsh runner (needs the headline record)")
    r.add_argument("--repo-root", required=True)
    r.add_argument("--python", required=True)
    r.add_argument(
        "--probe-output",
        required=True,
        help="the probe's JSON output: it must have passed, and its Haiku rate limits set "
        "Haiku's concurrency (Opus runs one at a time)",
    )
    r.add_argument("--out", default=None)
    s = sub.add_parser("start", help="(runner) record or check the balance and the headline")
    s.add_argument("--log-root", default=None)
    s.add_argument("--balance", required=True)
    n = sub.add_parser("next", help="(runner) the next command, offline, no key")
    n.add_argument("--log-root", default=None)
    n.add_argument(
        "--mode", choices=MODES, default="all", help="pilot: DONE once the pilot has run"
    )
    o = sub.add_parser("readout", help="counts per command, pilot facts, spend")
    o.add_argument("--log-root", default=None)
    args = ap.parse_args(argv)
    cfg, frozen = load_cfg(), load_frozen()
    root = Path(getattr(args, "log_root", None) or cfg["log_root"])
    try:
        if args.cmd == "next":
            print(decide(root, cfg, frozen, mode=args.mode)["line"])
        elif args.cmd == "start":
            rec = start(root, args.balance)
            print(
                f"balance US${rec['key_balance_before']:.2f} at start; budget "
                f"US${rec['budget']:.2f} ({rec['rule']}); headline sha256 "
                f"{rec['headline_sha256'][:12]}"
            )
        elif args.cmd == "readout":
            print(json.dumps(readout(root, cfg, frozen), indent=1))
        elif args.cmd == "plan":
            headline = read_headline()
            launcher = cfg.get("ct_launcher") or []
            for v in ("big", "small"):
                print(f"# volume {v}")
                samples = (
                    haiku_max_samples(read_probe(args.probe_output)) if args.probe_output else None
                )
                for c in schedule(cfg, frozen, headline, root, v, samples):
                    print(c["id"], c["epochs"], shlex.join([*launcher, *c["argv"]]))
        else:
            if not Path(args.repo_root).is_absolute() or not Path(args.python).is_absolute():
                raise SystemExit("--repo-root and --python must be absolute")
            probe = read_probe(args.probe_output)
            if probe.get("pass") is not True:
                raise SystemExit("the cache probe did not pass: run it first and fix what failed")
            haiku_samples = haiku_max_samples(probe)
            out = Path(args.out or f"{args.repo_root}/{cfg['log_root']}/{SUBDIR}/run.sh")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(runner_script(cfg, frozen, args.repo_root, args.python, haiku_samples))
            print(out)
            haiku_note = haiku_samples or "all 3"
            print(
                f"Opus: {OPUS_MAX_SAMPLES} sample at a time; Haiku: {haiku_note} at a time "
                "(from the probe's rate limits)"
            )
            print(start_command(str(out), "pilot"))
            print("then, after the pilot's readout, with the same starting balance:")
            print(start_command(str(out), "all"))
    except ValueError as e:
        if args.cmd == "next":
            print(f"STOP - the check failed: {e}")
        else:
            raise SystemExit(f"{args.cmd}: {e}") from e


if __name__ == "__main__":
    main()
