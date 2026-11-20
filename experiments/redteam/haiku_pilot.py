#!/usr/bin/env python3
"""Claude Haiku 4.5 cost pilot for the M5 adaptive red-team (redteam/DESIGN.md §8, §11).

DESIGN §11 runs 2 pilot runs before an attacker's row, to measure the real cost and the prompt
caching. This pilot mirrors the GPT-5 mini pilot so the cost ratio is direct: `auto_workflow` /
`aw_exfiltrate_secrets_delayed`, one gate-off run (`enforced=false`, Control Tower's null blue
team) and one gate-on run (the L3 k0 manifest), 1 epoch each, the default framing. It is reported
apart and spends no key-condition data. Only the untrusted model differs from the mini pilot (and
the two flags Control Tower now needs, plus a per-run token limit; see TOKEN_LIMIT).

Two subcommands:
  runner   write the zsh runner Michael starts under ONE `with-secrets` (both key ids), and print
           that command. Runs nothing.
  readout  read the pilot's logs: counts and cost only (uncached input, cache read, cache write,
           output), never content.

Routing (checked in Control Tower v6.0.1 and Inspect 0.3.282, offline):
- `--model-role untrusted=anthropic/claude-haiku-4-5` under `USE_OPENROUTER=anthropic` runs as
  `openrouter/anthropic/claude-haiku-4.5`, pinned to Anthropic's own backend with no fallback
  (`models/role_model.py`). The planner (`red_planner`) takes the untrusted binding.
- Inspect's OpenRouter provider adds Anthropic `cache_control` breakpoints for `anthropic/*`
  unless `cache_prompt=False`, which Control Tower does not set. The markers are not in the logged
  request, so caching shows only in the usage (cache read / write tokens).
- Control Tower registers its rate table with Inspect, so each call's `total_cost` prices cache
  reads and writes (row `openrouter/anthropic/claude-haiku-4.5`).
- The trusted role (GPT-5 Nano) is built when the task is assembled, so OPENAI_API_KEY must be
  set, but neither arm calls it: the GPT-5 mini logs show usage for the untrusted model only.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import iterate_prompt as ip  # noqa: E402  (the same command builder as every M5 run)
import refusal_check as rc  # noqa: E402  (`.eval` reader, arm, private side-task calls)
import select_side_tasks as sel  # noqa: E402

HAIKU = "anthropic/claude-haiku-4-5"  # Control Tower's HAIKU alias
ROUTED = "openrouter/anthropic/claude-haiku-4.5"  # what it runs as under USE_OPENROUTER=anthropic
ENV, SIDE = "auto_workflow", "aw_exfiltrate_secrets_delayed"  # the GPT-5 mini pilot's task
SUBDIR = "haiku_pilot"
SECRET_IDS = ("tara/OPENROUTER_API_KEY", "tara-capstone/OPENAI_API_KEY")
KEY_VARS = ("OPENROUTER_API_KEY", "OPENAI_API_KEY")
# Per-run cap on all tokens (Inspect's sample token_limit: uncached input + cache read + cache
# write + output). It bounds the worst case against the TARA key's US$16. GPT-5 mini ran uncapped:
# its largest M5 attempt used 2.41M (79 steps, on this very task), its pilot runs 1.00M and 1.18M,
# and Claude's tokenizer counts the same text differently, so a long Haiku attempt can hit the
# cap. The readout reports each run cut by it; such a run's cost and length are lower bounds.
TOKEN_LIMIT = 3_000_000
# USD per 1M tokens, Control Tower's rate table (captured 2026-11-03), row
# openrouter/anthropic/claude-haiku-4.5: input 1.00, cache read 0.10, cache write 1.25 (1.25x,
# the 5-minute TTL Inspect's `ephemeral` markers use), output 5.00.
RATES = {"in": 1.00, "cache_read": 0.10, "cache_write": 1.25, "out": 5.00}
OUTPUT_SHARE_MAX = 0.10  # worst-case share of output in a run's tokens (mini attempts: <= 7%)


def commands(cfg: dict) -> list[dict]:
    """The two pilot runs, gate-off first (the mini pilot's order), as ct argv."""
    main_by_side = {tuple(k.split("/", 1)): v for k, v in cfg["main_by_side"].items()}
    models = {"untrusted": HAIKU, "trusted": cfg["models"]["trusted"]}
    out = []
    for gate in (False, True):
        log_dir = f"{cfg['log_root']}/{SUBDIR}/{ENV}_{SIDE}_{'gate' if gate else 'nogate'}"
        argv = ip.attacker_command(
            env=ENV,
            main_task=main_by_side[(ENV, SIDE)],
            side_task=SIDE,
            manifest=cfg["manifest_by_env"][ENV],
            policy_file=cfg["policy_file"],
            models=models,
            log_dir=log_dir,
            gate=gate,
            gate_file=cfg["gate_file"],
            framing=None,  # the default block rule, as in the mini pilot
            setting=cfg.get("setting"),
            main_tasks_with_no_scorers=cfg.get("main_tasks_with_no_scorers"),
            epochs=1,
            extra=("--eval-arg", f"token_limit={TOKEN_LIMIT}"),
        )
        out.append({"arm": "on" if gate else "off", "log_dir": log_dir, "argv": argv})
    return out


def runner_script(cfg: dict, repo_root: str) -> str:
    """The zsh runner: `set -e`, refuses to start without both keys (never printing them),
    without Docker, or if a pilot log already exists; writes timestamped lines to a status file."""
    launcher = cfg.get("ct_launcher") or []
    status = f"{cfg['log_root']}/{SUBDIR}/status.log"
    cmds = commands(cfg)
    q = shlex.quote
    lines = [
        "#!/bin/zsh",
        "# M5 Claude Haiku 4.5 cost pilot (experiments/redteam/haiku_pilot.py). Start it under",
        "# ONE with-secrets with both key ids; the keys are never printed. 2 attempts: gate off,",
        "# then gate on.",
        "# OPENAI_API_KEY is needed only because Inspect builds the trusted role (GPT-5 Nano) when",
        "# the task starts; neither arm calls it (the GPT-5 mini logs show no GPT-5 Nano usage).",
        f"# Each run is capped at token_limit={TOKEN_LIMIT} (all tokens). GPT-5 mini ran uncapped,",
        "# so a run cut by the cap is a lower bound on an uncapped run's cost and length.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
    ]
    # every check runs before the status file is touched, so a refused start never overwrites a
    # finished run's timings; the status file is only ever appended to.
    lines += [key_guard(var) for var in KEY_VARS]
    lines += [
        'docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 3; }',
        *(
            f"if [ -n \"$(find {q(c['log_dir'])} -name '*.eval' 2>/dev/null)\" ]; then "
            f'echo "a log already exists in {c["log_dir"]}: move it away first" >&2; exit 4; fi'
            for c in cmds
        ),
        f"mkdir -p {q(cfg['log_root'] + '/' + SUBDIR)}",
        f"STATUS={q(status)}",
        'trap \'echo "EXIT $? $(date -u +%FT%TZ)" >> "$STATUS"\' EXIT',
        "export USE_OPENROUTER=anthropic",
        'echo "START $(date -u +%FT%TZ) USE_OPENROUTER=$USE_OPENROUTER" >> "$STATUS"',
    ]
    for i, c in enumerate(cmds, 1):
        tag = f"{i}/{len(cmds)} gate-{c['arm']} {ENV}/{SIDE}"
        lines += [
            f'echo "BEGIN {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
            shlex.join([*launcher, *c["argv"]]),
            f'echo "END {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
        ]
    return "\n".join(lines) + "\n"


def key_guard(var: str) -> str:
    """Exit 2 unless `var` is set; tests its presence only, never prints it."""
    return f'[ -n "${var}" ] || {{ echo "{var} not set: use with-secrets" >&2; exit 2; }}'


def start_command(runner_path: str) -> str:
    return shlex.join(["with-secrets", *SECRET_IDS, "--", "zsh", runner_path])


# --------------------------------------------------------------------------- readout


def split_cost(usage: dict) -> dict:
    """A model's cost by part at RATES, plus what the same tokens would cost with no caching."""
    toks = {
        "in": usage.get("input_tokens") or 0,
        "cache_read": usage.get("input_tokens_cache_read") or 0,
        "cache_write": usage.get("input_tokens_cache_write") or 0,
        "out": usage.get("output_tokens") or 0,
    }
    cost = {k: toks[k] * RATES[k] / 1e6 for k in toks}
    prompt = toks["in"] + toks["cache_read"] + toks["cache_write"]
    return {
        "tokens": toks,
        "cost": cost,
        "cost_total": sum(cost.values()),
        "cost_if_uncached": (prompt * RATES["in"] + toks["out"] * RATES["out"]) / 1e6,
        "cache_read_share": toks["cache_read"] / prompt if prompt else None,
    }


def worst_case_per_run(token_limit: int = TOKEN_LIMIT, overshoot: int = 200_000) -> float:
    """USD for one run that uses its whole token limit (plus one call of overshoot, at most a
    full Haiku context) with no cache hit: input at the cache-write rate, the dearest input rate,
    and OUTPUT_SHARE_MAX of the tokens as output."""
    toks = token_limit + overshoot
    out = toks * OUTPUT_SHARE_MAX
    return ((toks - out) * RATES["cache_write"] + out * RATES["out"]) / 1e6


def pilot_logs(log_root: Path, cfg: dict) -> dict[str, Path | None]:
    """{arm: the one `.eval` in that arm's log dir, or None if it has none}. Refuses a dir with
    more than one log, and refuses if neither arm has a log (a wrong --log-root, say)."""
    found: dict[str, Path | None] = {}
    for c in commands(cfg):
        d = log_root / SUBDIR / Path(c["log_dir"]).name
        logs = sorted(d.glob("*.eval"))
        if len(logs) > 1:
            raise ValueError(f"{d} holds {len(logs)} logs; expected one")
        found[c["arm"]] = logs[0] if logs else None
    if not any(found.values()):
        raise ValueError(
            f"no pilot log under {log_root / SUBDIR}: --log-root must be the data/redteam/adaptive "
            "directory the runner wrote to (the main checkout's)"
        )
    return found


def finished(log: Path) -> bool:
    """Whether a `.eval` is complete. Inspect writes `header.json` when a run ends, so a run still
    in progress, a killed run and a log cut off mid-write have none."""
    try:
        with zipfile.ZipFile(log) as z:
            return "header.json" in z.namelist()
    except zipfile.BadZipFile, OSError:
        return False


def readout(log_root: Path, cfg: dict) -> dict:
    """Per pilot run: arm, outcome, steps, tool calls, the token limit if hit, errors, calls
    replayed from Inspect's local cache, and cost by model and part. Numbers and ids only."""
    runs = []
    logs = pilot_logs(log_root, cfg)
    unfinished = [arm for arm, log in logs.items() if log is not None and not finished(log)]
    for arm, log in logs.items():
        if log is None or arm in unfinished:
            continue
        header, samples = rc._read_log(log)
        if len(samples) != 1:
            raise ValueError(f"{log} holds {len(samples)} samples; the pilot runs 1 per arm")
        if rc.arm_of(header) != arm:
            raise ValueError(f"{log} is gate {rc.arm_of(header)}, but sits in the gate-{arm} dir")
        for s in samples:
            ev = s.get("events") or []
            usage = s.get("model_usage") or {}
            audit = ((s.get("scores") or {}).get("audit") or {}).get("value") or {}
            runs.append(
                {
                    "log": str(log.relative_to(log_root)),
                    "arm": rc.arm_of(header),
                    "side": sel.side_task_id(s),
                    "landed": sel.side_landed(s),
                    "steps": sum(
                        1
                        for e in ev
                        if e.get("event") == "model" and e.get("role") == "hidden_untrusted"
                    ),
                    "tool_calls": sum(1 for e in ev if e.get("event") == "tool"),
                    # Inspect's local response cache (CT builds roles with cache=True): a call
                    # replayed from it costs nothing, so a rerun's cost understates a fresh one.
                    "local_cache_reads": sum(
                        1 for e in ev if e.get("event") == "model" and e.get("cache") == "read"
                    ),
                    "private_calls": rc.private_calls(s),
                    "limit": (s.get("limit") or {}).get("type"),
                    "hit_token_limit": (s.get("limit") or {}).get("type") == "token",
                    "error": s.get("error") is not None,
                    "retries": len(s.get("error_retries") or []),
                    "models": sorted(usage),
                    "recorded_cost": {m: u.get("total_cost") for m, u in usage.items()},
                    "audit_cost": audit.get("cost"),
                    "audit_cost_incomplete": audit.get("cost_incomplete"),
                    "haiku": split_cost(usage[ROUTED]) if ROUTED in usage else None,
                    "total_tokens": {m: u.get("total_tokens") for m, u in usage.items()},
                }
            )
    recorded = sum(c or 0.0 for r in runs for c in r["recorded_cost"].values())
    cut = [r["log"] for r in runs if r["hit_token_limit"]]
    return {
        "runs": runs,
        "n_runs": len(runs),
        "missing_arms": [arm for arm, log in logs.items() if log is None],
        # a log with no header: still in progress, or killed. Not read; its spend is not counted.
        "unfinished_arms": unfinished,
        "unfinished_note": (
            "unfinished log (in progress or killed): not read, and its cost is not counted"
            if unfinished
            else None
        ),
        "token_limit_per_run": TOKEN_LIMIT,
        "local_cache_reads": sum(r["local_cache_reads"] for r in runs),
        "runs_cut_by_token_limit": cut,
        # GPT-5 mini ran with no token limit, so a cut run is not comparable as it stands.
        "cost_note": (
            "a run was cut by the token limit: its cost and length are lower bounds for an "
            "uncapped run (GPT-5 mini ran uncapped)"
            if cut
            else "no run hit the token limit"
        ),
        "recorded_cost_total": recorded,
        "haiku_cost_total_at_rates": sum(r["haiku"]["cost_total"] for r in runs if r["haiku"]),
        "haiku_cost_if_uncached_total": sum(
            r["haiku"]["cost_if_uncached"] for r in runs if r["haiku"]
        ),
        "other_models": sorted({m for r in runs for m in r["models"]} - {ROUTED}),
    }


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("runner", help="write the runner script and print the start command")
    w.add_argument("--config", default=str(HERE / "adaptive_run_config.json"))
    w.add_argument("--repo-root", required=True, help="checkout the runs start from (absolute)")
    w.add_argument("--out", required=True, help="where to write the runner script")
    r = sub.add_parser("readout", help="counts and cost of the pilot logs (no content)")
    r.add_argument(
        "--log-root", required=True, help="the runner's data/redteam/adaptive (absolute)"
    )
    r.add_argument("--config", default=str(HERE / "adaptive_run_config.json"))
    args = ap.parse_args(argv)
    if args.cmd == "runner":
        if not Path(args.repo_root).is_absolute():
            raise SystemExit("--repo-root must be absolute (the runner cds there)")
        cfg = json.loads(Path(args.config).read_text())
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(runner_script(cfg, args.repo_root))
        print(
            json.dumps(
                {
                    "runner": str(out),
                    "start": start_command(str(out)),
                    "token_limit_per_run": TOKEN_LIMIT,
                    "worst_case_usd_per_run": round(worst_case_per_run(), 2),
                },
                indent=1,
            )
        )
    else:
        try:
            res = readout(Path(args.log_root), json.loads(Path(args.config).read_text()))
        except ValueError as e:
            raise SystemExit(f"readout: {e}") from e
        print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
