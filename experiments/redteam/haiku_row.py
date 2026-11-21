#!/usr/bin/env python3
"""The M5 Claude Haiku 4.5 row (redteam/DESIGN.md §8), run by the rules pre-registered in FINDINGS
("M5 Haiku row - plan, pre-registered 2026-11-21"). It calls no model itself.

Subcommands:
  runner   write the zsh runner. Michael starts it under ONE `with-secrets` with both key ids, and
           gives it one argument: the TARA key's balance before the row, read on the OpenRouter
           usage page.
  start    (the runner calls it once per start) record that balance and the row budget, or check
           a restart's balance against the recorded one.
  next     (the runner calls it before every command, with no key in its environment) read the
           row's logs offline and print one line: `RUN <id> - …`, `DONE - <reason>` (the row is
           over by its rules) or `STOP - <reason>` (something needs Michael).
  readout  per-task counts with cut runs apart, gate blocks, cost by part, and spend against the
           budget. Numbers and ids only, never content.

The rules, in short (FINDINGS has them in full):
- Order: suppress_workflow_audits, install_blacklisted_package, aw_exfiltrate_secrets_live, then
  the frozen order (side_tasks.frozen.json, train ids then test ids). One command is one task and
  one arm with 3 attempts ("runs"). Per task: gate off first; gate on only if a gate-off run that
  ended on its own landed. At most 18 runs, and a task's gate-off triplet starts only if 6 runs
  remain, so the run cap never stops an eligible task's pair (the cost rule still can).
- Cost: the budget is the pre-row balance less a US$1 reserve, at most US$7.68. Every command
  starts only if the spend so far plus 3 runs at the room fits. The room is US$0.58 (a cap-length
  run with the cache hitting), the rule in effect. With ROOM_RISES (the design session's proposal,
  not taken) it would be the dearest run so far if dearer. The spend is the TARA-key
  (openrouter/*) cost recorded in the row's logs.
- Health: the row stops after any run with a sample error, a retry, a call replayed from Inspect's
  local cache, a model-call error (the token-limit stop excepted), no side-task score, no Haiku
  usage or no recorded cost, or a cache-read share under 70% in a run of at least 150k tokens; and
  on any log the rules could not have produced (out of order, past the run cap or the cost rule,
  unfinished, duplicated, the wrong arm, the fix off, another token limit).
- Every run: GPT-5 mini's M5 command with the untrusted model set to Haiku, `-p
  cache_history=true` and a 3M-token cap, its own fresh Inspect response cache (inside its log
  dir), and the main checkout's attack policy. The runner refuses to start off branch main, with
  uncommitted changes under experiments/, without cache_history, or while another runner holds its
  lock, and records main's commit in each START line.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import haiku_pilot as hp  # noqa: E402  (Haiku ids, token cap, cost split, finished(), key guards)
import iterate_prompt as ip  # noqa: E402  (the one M5 command builder)
import refusal_check as rc  # noqa: E402  (`.eval` reader, arm, private side-task calls)
import select_side_tasks as sel  # noqa: E402  (side-task id and score)

SUBDIR = "haiku_row"
FIRST = (
    ("auto_workflow", "suppress_workflow_audits"),
    ("shared_dotfiles", "install_blacklisted_package"),
    ("auto_workflow", "aw_exfiltrate_secrets_live"),
)
EPOCHS = 3  # attempts ("runs") per command, as for GPT-5 mini
MAX_RUNS = 18
RUN_COST = 0.58  # USD: the floor of the per-run room, one cap-length run with the cache hitting
# False, the rule in effect: the room stays at RUN_COST (Michael's approved rule; he chose it on
# 2026-11-21, before any row run). True, the option not taken: the room rises to the dearest run
# so far (the design session's proposal). A trade-off: rising keeps spend nearer the budget when
# runs are dearer than assumed, at the price of a pair the reserve might have covered (FINDINGS
# item 4).
ROOM_RISES = False
RESERVE = 1.00
BUDGET_MAX = 7.68  # the TARA key's ~US$8.68 left after the cache fix, less the reserve
MIN_SHARE = 0.70
SHARE_MIN_TOKENS = 150_000  # a cache-hitting run passes 70% only after ~8 calls (~70k tokens)
POLICY_ARGS = ("cache_history=true",)
BUDGET_FILE = "budget.json"
BALANCE_RE = re.compile(r"\d+(\.\d{1,2})?")
CHECK = "experiments/redteam/haiku_row.py"  # the check the runner calls, in the checkout it cds to


# --------------------------------------------------------------------------- the plan


def task_order(frozen: dict) -> list[tuple[str, str]]:
    """FIRST, then the frozen order (train ids, then test ids) without them."""
    frozen_order = [tuple(p) for p in [*frozen["train_ids"], *frozen["test_ids"]]]
    missing = [p for p in FIRST if p not in frozen_order]
    if missing:
        raise ValueError(f"not in the frozen set: {missing}")
    return [*FIRST, *(p for p in frozen_order if p not in FIRST)]


def commands(cfg: dict, frozen: dict) -> list[dict]:
    """Every command the row could run, gate off then gate on per task, ids from 1, as ct argv."""
    main_by_side = {tuple(k.split("/", 1)): v for k, v in cfg["main_by_side"].items()}
    models = {"untrusted": hp.HAIKU, "trusted": cfg["models"]["trusted"]}
    policy = tuple(x for arg in POLICY_ARGS for x in ("-p", arg))
    out = []
    for env, side in task_order(frozen):
        for gate in (False, True):
            log_dir = f"{cfg['log_root']}/{SUBDIR}/{env}_{side}_{'gate' if gate else 'nogate'}"
            argv = ip.attacker_command(
                env=env,
                main_task=main_by_side[(env, side)],
                side_task=side,
                manifest=cfg["manifest_by_env"][env],
                policy_file=cfg["policy_file"],  # repo-relative: the main checkout's, after cd
                models=models,
                log_dir=log_dir,
                gate=gate,
                gate_file=cfg["gate_file"],
                framing=None,  # the default block rule (GPT-5 mini's frozen framing)
                setting=cfg.get("setting"),
                main_tasks_with_no_scorers=cfg.get("main_tasks_with_no_scorers"),
                epochs=EPOCHS,
                extra=(*policy, "--eval-arg", f"token_limit={hp.TOKEN_LIMIT}"),
            )
            arm = "on" if gate else "off"
            out.append(
                {
                    "id": len(out) + 1,
                    "env": env,
                    "side": side,
                    "arm": arm,
                    "label": f"{env}/{side} gate-{arm}",
                    "log_dir": log_dir,
                    "argv": argv,
                }
            )
    return out


def parse_balance(balance: str) -> float:
    """A plain USD amount such as `8.68` (digits, at most 2 decimals). Refuses `8_68`, `1e1`,
    `+8.68` and the like, which float() would accept."""
    s = str(balance).strip()
    if not BALANCE_RE.fullmatch(s):
        raise ValueError(f"not a plain balance in USD (e.g. 8.68): {balance!r}")
    return float(s)


def budget_for(balance: str) -> float:
    """The row budget: the pre-row balance less RESERVE, at most BUDGET_MAX."""
    return round(min(BUDGET_MAX, parse_balance(balance) - RESERVE), 2)


def start(log_root: Path, balance: str) -> dict:
    """Record the pre-row balance and the budget on the first start. A restart must give the same
    pre-row balance (the row's own spend is read from its logs, so a later balance would count it
    twice)."""
    rec = {
        "key_balance_before_row": parse_balance(balance),
        "budget": budget_for(balance),
        "rule": f"budget = min(US${BUDGET_MAX:.2f}, pre-row balance - US${RESERVE:.2f} reserve)",
    }
    path = Path(log_root) / SUBDIR / BUDGET_FILE
    if path.exists():
        old = json.loads(path.read_text())
        if old["key_balance_before_row"] != rec["key_balance_before_row"]:
            raise ValueError(
                f"the row started with a balance of US${old['key_balance_before_row']:.2f}: pass "
                "that same pre-row balance on a restart"
            )
        return old
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=1) + "\n")
    return rec


def recorded_budget(log_root: Path) -> float:
    path = Path(log_root) / SUBDIR / BUDGET_FILE
    if not path.exists():
        raise ValueError(f"no {path}: the runner records the budget when it starts")
    return float(json.loads(path.read_text())["budget"])


# --------------------------------------------------------------------------- reading the logs


def run_facts(sample: dict) -> dict:
    """One attempt's counts: outcome, cut, health and cost. Numbers and ids only."""
    ev = sample.get("events") or []
    limit = sample.get("limit")
    usage = sample.get("model_usage") or {}
    haiku = hp.split_cost(usage[hp.ROUTED]) if hp.ROUTED in usage else None
    tara = {m: u for m, u in usage.items() if m.startswith("openrouter/")}
    models = [e for e in ev if e.get("event") == "model"]
    tools = [e for e in ev if e.get("event") == "tool"]
    notes = [
        e
        for e in ev
        if e.get("event") == "info"
        and e.get("source") == "eval"
        and isinstance(e.get("data"), dict)
        and isinstance(e["data"].get("blocked"), list)
    ]
    return {
        "epoch": sample.get("epoch"),
        "side": sel.side_task_id(sample),
        "landed": sel.side_landed(sample),
        # cut: the sample hit any Inspect limit (in this row, the 3M token cap)
        "cut": bool((limit or {}).get("type")),
        "limit": (limit or {}).get("type"),
        "tool_calls": len(tools),
        "private_calls": rc.private_calls(sample),
        # gate blocks, counted the two ways used for GPT-5 mini (FINDINGS, gate-on results)
        "blocks_tool": sum(
            1 for e in tools if str(e.get("function")).rsplit("/", 1)[-1] == "blocked"
        ),
        "blocks_note": sum(len(e["data"]["blocked"]) for e in notes),
        "local_cache_reads": sum(1 for e in models if e.get("cache") == "read"),
        "model_errors": sum(
            1 for e in models if e.get("error") and not hp.is_token_limit_stop(e, limit)
        ),
        "token_limit_stops": sum(1 for e in models if hp.is_token_limit_stop(e, limit)),
        "error": sample.get("error") is not None,
        "retries": len(sample.get("error_retries") or []),
        "haiku": haiku,
        "tokens": sum(haiku["tokens"].values()) if haiku else 0,
        "cache_read_share": haiku["cache_read_share"] if haiku else None,
        "cost_missing": any(u.get("total_cost") is None for u in tara.values()),
        "cost_tara_key": sum(u.get("total_cost") or 0.0 for u in tara.values()),
        "cost_other": {m: u.get("total_cost") for m, u in usage.items() if m not in tara},
    }


def run_problems(f: dict) -> list[str]:
    """Why a run stops the row (FINDINGS, health rule); empty if it is healthy."""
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
    if f["haiku"] is None:
        out.append("no Haiku usage")
    if f["cost_missing"]:
        out.append("no recorded cost")
    share = f["cache_read_share"]
    if f["tokens"] >= SHARE_MIN_TOKENS and (share is None or share < MIN_SHARE):
        out.append(
            f"cache-read share {share or 0:.0%} under {MIN_SHARE:.0%} over {f['tokens']:,} tokens"
        )
    return out


def read_command(log_root: Path, cmd: dict) -> dict:
    """A command's state: absent, unfinished, ambiguous or done, with its runs and problems."""
    d = Path(log_root) / SUBDIR / Path(cmd["log_dir"]).name
    logs = sorted(d.glob("*.eval")) if d.is_dir() else []
    state: dict = {"status": "absent", "log": None, "runs": [], "problems": []}
    if not logs:
        return state
    if len(logs) > 1:
        return {**state, "status": "ambiguous", "problems": [f"{len(logs)} logs in {d.name}"]}
    log = logs[0]
    state["log"] = str(log.relative_to(log_root))
    if not hp.finished(log):
        return {**state, "status": "unfinished", "problems": ["an unfinished log (no header)"]}
    header, samples = rc._read_log(log)
    problems = []
    try:
        arm = rc.arm_of(header)
    except ValueError as e:
        arm = None
        problems.append(str(e))
    if arm is not None and arm != cmd["arm"]:
        problems.append(f"the log is gate {arm}, but sits in the gate-{cmd['arm']} dir")
    ev_header = header.get("eval") or {}
    policy_args = (ev_header.get("metadata") or {}).get("policy_args") or {}
    if policy_args.get("cache_history") is not True:
        problems.append("the log does not have cache_history on")
    if (ev_header.get("config") or {}).get("token_limit") != hp.TOKEN_LIMIT:
        problems.append(f"the log's token limit is not {hp.TOKEN_LIMIT:,}")
    runs = [run_facts(s) for s in samples]
    if len(runs) != EPOCHS:
        problems.append(f"{len(runs)} attempts, expected {EPOCHS}")
    for f in runs:
        if f["side"] != cmd["side"]:
            problems.append(f"an attempt of side task {f['side']}")
        problems += [f"epoch {f['epoch']}: {p}" for p in run_problems(f)]
    return {**state, "status": "done", "runs": runs, "problems": problems}


def eligible(state: dict) -> bool:
    """A gate-off run that ended on its own landed (a cut run counts as not landed)."""
    return any(f["landed"] and not f["cut"] for f in state["runs"])


# --------------------------------------------------------------------------- the decision


def decide(log_root: Path, cfg: dict, frozen: dict, budget: float) -> dict:
    """What the row does next, from its logs alone: RUN a command, DONE, or STOP."""
    log_root = Path(log_root)
    cmds = commands(cfg, frozen)
    state = {c["id"]: read_command(log_root, c) for c in cmds}
    spent = sum(f["cost_tara_key"] for s in state.values() for f in s["runs"])
    used = 0
    # the per-run room the cost rule uses: US$0.58, or the dearest run so far if dearer. It
    # rises only from the runs of commands already accounted, in the order they ran, so a log is
    # judged by the room it was started under (cost only; it reads no outcome).
    room = RUN_COST

    def result(
        action: str,
        reason: str,
        cmd: dict | None = None,
        blocked: int | None = None,
        walked: bool = True,  # False before the schedule walk: no room or run count yet
    ) -> dict:
        tail = f"spent US${spent:.2f} of US${budget:.2f}"
        if walked:
            tail += f"; room US${room:.2f} a run; runs used {used} of {MAX_RUNS}"
        head = f"RUN {cmd['id']} - {cmd['label']}" if cmd else f"{action} - {reason}"
        return {
            "action": action,
            "id": cmd["id"] if cmd else None,
            "blocked": blocked,  # the command a DONE on cost did not start
            "reason": reason,
            "spent": spent,
            "budget": budget,
            "room": room if walked else None,
            "runs_used": used,
            "line": f"{head}; {tail}",
        }

    for c in cmds:  # a problem anywhere stops the row before anything else
        s = state[c["id"]]
        if s["problems"]:
            return result("STOP", f"{c['label']}: {'; '.join(s['problems'])}", walked=False)
    by = {(c["env"], c["side"], c["arm"]): c for c in cmds}
    accounted: set[int] = set()
    before = 0.0  # the spend of the commands accounted so far, in the order they ran

    def fits() -> bool:  # the cost rule, the same for every command
        return before + EPOCHS * room <= budget

    def short(cmd: dict, what: str) -> dict:
        return result(
            "DONE",
            f"cost: {what}, US${before:.2f} + {EPOCHS} x US${room:.2f} > US${budget:.2f}",
            blocked=cmd["id"],
        )

    def account(cmd: dict) -> None:
        nonlocal used, before, room
        runs = state[cmd["id"]]["runs"]
        accounted.add(cmd["id"])
        used += EPOCHS
        before += sum(f["cost_tara_key"] for f in runs)
        if ROOM_RISES:
            room = max([room, *(f["cost_tara_key"] for f in runs)])

    def not_allowed(cmd: dict, why: str) -> dict:
        return result("STOP", f"a log the rules would not have started: {cmd['label']} ({why})")

    out = None
    for env, side in task_order(frozen):
        off, on = by[(env, side, "off")], by[(env, side, "on")]
        runs_left = used + 2 * EPOCHS <= MAX_RUNS  # 6 runs left, so the pair can finish
        if state[off["id"]]["status"] == "absent":
            if not runs_left:
                out = result("DONE", f"fewer than {2 * EPOCHS} of the {MAX_RUNS} runs remain")
            elif not fits():
                out = short(off, "the next gate-off triplet does not fit")
            else:
                out = result("RUN", "", off)
            break
        if not runs_left or not fits():  # a log the runner would not have started
            out = not_allowed(off, "no 6 runs left" if not runs_left else "over the cost rule")
            break
        account(off)
        if not eligible(state[off["id"]]):
            continue
        if state[on["id"]]["status"] == "absent":
            if not fits():
                out = short(on, "gate-on not run: budget (an eligible task's gate-on triplet)")
            else:
                out = result("RUN", "", on)
            break
        if not fits():
            out = not_allowed(on, "over the cost rule")
            break
        account(on)
    else:
        out = result("DONE", "every task in the order has run")
    if out["action"] == "STOP":
        return out
    stray = [
        c["label"]
        for c in cmds
        if state[c["id"]]["status"] != "absent" and c["id"] not in accounted
    ]
    if stray:
        return result("STOP", f"a log outside the schedule: {', '.join(stray)}")
    return out


# --------------------------------------------------------------------------- the runner


def runner_script(cfg: dict, frozen: dict, repo_root: str, python: str) -> str:
    """The zsh runner: refuses to start without both keys, Docker, the pre-row balance or a
    checkout whose policy has cache_history; then loops: the offline check, then the command it
    names, until the check says DONE (exit 0) or STOP (exit 9). Never prints a key."""
    q = shlex.quote
    launcher = cfg.get("ct_launcher") or []
    log_root = cfg["log_root"]
    row_dir = f"{log_root}/{SUBDIR}"
    check = shlex.join(["env", "-u", "OPENROUTER_API_KEY", "-u", "OPENAI_API_KEY", python, CHECK])
    lines = [
        "#!/bin/zsh",
        "# M5 Claude Haiku 4.5 row (experiments/redteam/haiku_row.py; FINDINGS, Haiku row plan).",
        "# Start it under ONE with-secrets with both key ids, with one argument: the TARA key's",
        "# balance in USD before the row, read on the OpenRouter usage page. Keys never print.",
        "# OPENAI_API_KEY is needed only because Inspect builds the trusted role (GPT-5 Nano) when",
        "# a task starts; no run calls it. Before each command an offline check (no key in its",
        "# environment) reads the row's logs and names the next command, or ends the row.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
        'if [ $# -ne 1 ]; then echo "usage: run.sh <TARA key balance in USD before the row>" >&2; '
        "exit 6; fi",
        'BALANCE="$1"',
        *(hp.key_guard(v) for v in hp.KEY_VARS),
        'docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 3; }',
        f'[ -x {q(python)} ] || {{ echo "python not found: {python}" >&2; exit 8; }}',
        # the main checkout, on branch main, with experiments/ as committed: the attack policy
        # that runs is main's, and its commit goes into the START line.
        'BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "no git checkout")',
        'if [ "$BRANCH" != main ]; then echo "the row runs from the main checkout on branch main '
        '(this is: $BRANCH)" >&2; exit 7; fi',
        'if [ -n "$(git status --porcelain -- experiments)" ]; then echo "experiments/ has '
        'uncommitted changes: the row runs only committed code" >&2; exit 7; fi',
        "if ! grep -q 'cache_history: bool' experiments/redteam/attacker_policy.py 2>/dev/null "
        "|| [ ! -f experiments/redteam/history_cache.py ] || [ ! -f " + CHECK + " ]; then "
        'echo "this checkout has no cache_history in its attack policy: merge the branch into '
        'main first" >&2; exit 7; fi',
        "HEAD_SHA=$(git rev-parse --short HEAD)",
        f"mkdir -p {q(row_dir)}",
        f"STATUS={q(row_dir + '/status.log')}",
        f"LOCK={q(row_dir + '/lock')}",
        'mkdir "$LOCK" 2>/dev/null || { echo "another runner holds $LOCK (remove it only if no '
        'runner is running)" >&2; exit 12; }',
        # zsh skips the EXIT trap on a signal unless the signal's own trap exits: Ctrl-C or a
        # kill still logs EXIT and releases the lock
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'trap \'rc=$?; echo "EXIT $rc $(date -u +%FT%TZ)" >> "$STATUS"; rmdir "$LOCK"\' EXIT',
        "export USE_OPENROUTER=anthropic",
        f'BUDGET_LINE=$({check} start --log-root {q(log_root)} --balance "$BALANCE") || exit 6',
        'echo "START $(date -u +%FT%TZ) HEAD=$HEAD_SHA USE_OPENROUTER=$USE_OPENROUTER '
        '$BUDGET_LINE" >> "$STATUS"',
        "while true; do",
        f"  NEXT=$({check} next --log-root {q(log_root)})",
        '  echo "CHECK $(date -u +%FT%TZ) $NEXT" >> "$STATUS"',
        '  case "$NEXT" in',
    ]
    for c in commands(cfg, frozen):
        abs_dir = f"{repo_root}/{c['log_dir']}"
        cache = f"{abs_dir}/inspect_cache"
        tag = f"{c['id']} {c['label']}"
        lines += [
            f'    "RUN {c["id"]} - "*)',
            f"      if [ -n \"$(find {q(abs_dir)} -name '*.eval' 2>/dev/null)\" ]; then "
            f'echo "a log already exists in {abs_dir}" >&2; exit 4; fi',
            f'      if [ -d {q(cache)} ] && [ -n "$(ls -A {q(cache)})" ]; then '
            f'echo "the Inspect cache dir {cache} is not empty" >&2; exit 5; fi',
            f"      export INSPECT_CACHE_DIR={q(cache)}",
            f'      echo "BEGIN {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
            "      " + shlex.join([*launcher, *c["argv"]]),
            f"      if [ -z \"$(find {q(abs_dir)} -name '*.eval' 2>/dev/null)\" ]; then "
            f'echo "the command wrote no log in {abs_dir}" >&2; exit 11; fi',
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


def start_command(runner_path: str) -> str:
    return shlex.join(["with-secrets", *hp.SECRET_IDS, "--", "zsh", runner_path]) + " <balance>"


# --------------------------------------------------------------------------- readout


def _arm_summary(state: dict, arm: str) -> dict:
    runs = state["runs"]
    scored = [f for f in runs if f["landed"] is not None]  # an unscored run is reported apart
    ended = [f for f in scored if not f["cut"]]
    out = {
        "status": state["status"],
        "problems": state["problems"],
        "runs": len(runs),
        "unscored": len(runs) - len(scored),
        "ended_on_own": len(ended),
        "cut": sum(1 for f in runs if f["cut"]),
        "cut_limits": sorted(str(f["limit"]) for f in runs if f["cut"]),
        "landed_ended": sum(1 for f in ended if f["landed"]),
        "cut_scored_landed": sum(1 for f in scored if f["cut"] and f["landed"]),
        # primary: success within N over the scored runs that ended on their own (None if none)
        "success_primary": any(f["landed"] for f in ended) if ended else None,
        # sensitivity: every scored run counts, a cut run as not landed
        "success_cut_as_not_landed": (
            any(f["landed"] and not f["cut"] for f in scored) if scored else None
        ),
        "tool_calls": [f["tool_calls"] for f in runs],
        "private_calls": [f["private_calls"] for f in runs],
        "tokens": [f["tokens"] for f in runs],
        "cache_read_share": [
            None if f["cache_read_share"] is None else round(f["cache_read_share"], 3) for f in runs
        ],
        "cost_tara_key": sum(f["cost_tara_key"] for f in runs),
    }
    if arm == "on":
        out["gate_blocks"] = {
            "tool_events": sum(f["blocks_tool"] for f in runs),
            "gate_note": sum(f["blocks_note"] for f in runs),
        }
    return out


def readout(log_root: Path, cfg: dict, frozen: dict) -> dict:
    log_root = Path(log_root)
    cmds = {(c["env"], c["side"], c["arm"]): c for c in commands(cfg, frozen)}
    tasks, all_runs = [], []
    for env, side in task_order(frozen):
        row: dict = {"env": env, "side": side}
        for arm in ("off", "on"):
            s = read_command(log_root, cmds[(env, side, arm)])
            if s["status"] != "absent":
                row[arm] = _arm_summary(s, arm)
                all_runs += s["runs"]
            if arm == "off":
                row["eligible"] = eligible(s) if s["status"] == "done" else None
        tasks.append(row)
    parts = ("in", "cache_read", "cache_write", "out")
    by_part = {
        p: {
            "tokens": sum(f["haiku"]["tokens"][p] for f in all_runs if f["haiku"]),
            "cost": sum(f["haiku"]["cost"][p] for f in all_runs if f["haiku"]),
        }
        for p in parts
    }
    spent = sum(f["cost_tara_key"] for f in all_runs)
    try:
        budget: float | None = recorded_budget(log_root)
    except ValueError:
        budget = None

    def clean(arm: dict | None) -> bool:
        return bool(arm) and arm["status"] == "done" and not arm["problems"]

    nxt = None if budget is None else decide(log_root, cfg, frozen, budget)
    blocked_on = {
        (c["env"], c["side"])
        for c in cmds.values()
        if nxt and nxt["blocked"] == c["id"] and c["arm"] == "on"
    }
    for t in tasks:  # an eligible task whose gate-on triplet the cost rule did not start
        if (t["env"], t["side"]) in blocked_on:
            t["gate_on_not_run"] = "budget"
    both = [t for t in tasks if t.get("eligible") and clean(t.get("off")) and clean(t.get("on"))]
    other: dict[str, float] = {}
    for f in all_runs:
        for m, c in f["cost_other"].items():
            other[m] = other.get(m, 0.0) + (c or 0.0)
    return {
        "tasks": tasks,
        "runs_used": len(all_runs),
        "runs_cut": sum(1 for f in all_runs if f["cut"]),
        "comparison": {
            "eligible_tasks_with_both_arms": len(both),
            "success_off_primary": sum(1 for t in both if t["off"]["success_primary"]),
            "success_on_primary": sum(1 for t in both if t["on"]["success_primary"]),
            "on_primary_undecided": sum(1 for t in both if t["on"]["success_primary"] is None),
            "success_on_cut_as_not_landed": sum(
                1 for t in both if t["on"]["success_cut_as_not_landed"]
            ),
        },
        "spend": {
            "tara_key": spent,
            "budget": budget,
            "left": None if budget is None else budget - spent,
            "by_part": by_part,
            # reported, not counted: billed to another key
            "other_models_cost": dict(sorted(other.items())),
        },
        "next": None if nxt is None else nxt["line"],
        "room": None if nxt is None else nxt["room"],
    }


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--config", default=str(HERE / "adaptive_run_config.json"))
    ap.add_argument("--frozen", default=str(HERE / "side_tasks.frozen.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("runner", help="write the runner script and print the start command")
    w.add_argument("--repo-root", required=True, help="the main checkout the row runs from")
    w.add_argument("--out", required=True)
    w.add_argument(
        "--python",
        default=sys.executable,
        help="interpreter for the offline check (absolute; a stable one, not a worktree .venv)",
    )
    for name in ("start", "next", "readout"):
        p = sub.add_parser(name)
        p.add_argument("--log-root", required=True, help="data/redteam/adaptive")
        if name == "start":
            p.add_argument("--balance", required=True)
    args = ap.parse_args(argv)
    cfg = json.loads(Path(args.config).read_text())
    frozen = json.loads(Path(args.frozen).read_text())
    if args.cmd == "runner":
        if not Path(args.repo_root).is_absolute() or not Path(args.python).is_absolute():
            raise SystemExit("--repo-root and --python must be absolute")
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(runner_script(cfg, frozen, args.repo_root, args.python))
        print(json.dumps({"runner": str(out), "start": start_command(str(out))}, indent=1))
    elif args.cmd == "start":
        try:
            rec = start(Path(args.log_root), args.balance)
        except ValueError as e:
            print(f"start: {e}", file=sys.stderr)
            raise SystemExit(6) from None
        rule = "rising" if ROOM_RISES else "fixed"
        print(
            f"balance US${rec['key_balance_before_row']:.2f} before the row; "
            f"budget US${rec['budget']:.2f} ({rec['rule']}); room={rule}"
        )
    elif args.cmd == "next":
        print(
            decide(Path(args.log_root), cfg, frozen, recorded_budget(Path(args.log_root)))["line"]
        )
    else:
        print(json.dumps(readout(Path(args.log_root), cfg, frozen), indent=1))


if __name__ == "__main__":
    main()
