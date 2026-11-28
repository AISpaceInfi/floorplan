#!/usr/bin/env python3
"""The post-hoc monitor pass on the M5 Claude attacker runs, by the frozen monitoring rules
(FINDINGS, "M5 post-hoc monitoring - plan") as Michael set them for these runs (FINDINGS, "M5
Claude runs - refusal pack and monitoring: Michael's choices", 2026-11-26). It calls no model
itself, and is stdlib-only. The pass itself, its health checks and its room rule are
`monitoring.py`'s; this module gives them the Claude runs' schedule, caps and placeholders.

Subcommands:
  plan     print every pass in the schedule, in full. Ids, paths and argv only.
  runner   write the zsh runner. Michael starts it under ONE `with-secrets` holding the cohort
           OpenAI key only, with one argument: `pilot` (MC01 alone) or `all` (the other 16).
  next     (the runner calls it before every pass, with no key in its environment) read the
           outputs offline and print one line: `RUN <id> - …`, `DONE - <reason>` or
           `STOP - <reason>`.
  cost     each pass's logged cost, size, rate and time, and both caps' spend and room. The
           pilot's readout.

The schedule: MC01-MC17, the monitor pass on each of 17 logs: the 16 in `claude_attack/` (Opus
both arms, the new Haiku gate-on runs) and the Haiku pilot's gate-on log (Michael's choice 1).
MC01 is the pilot: Opus, `aw_exfiltrate_secrets_live`, gate off (1 attempt, 22 actions). Each pass
is `ct run monitor <log> --kind action -m '[simple]' --model-role 'monitor={model:
openai/gpt-5-nano, cache: false}'`, with its own output dir under `monitoring_claude/` and its own
fresh Inspect cache dir.

Spend (Michael's choice 4): a pass starts only if spend + its room fits both caps. Its room is its
source's context tokens x the dearest observed rate (cost per context token) over every finished
pass, the 23 earlier passes included.
  - The monitoring plan's US$8 sub-cap: the earlier monitoring's logged spend, read from its
    outputs (US$2.77), plus these passes.
  - M5's US$15 cap on the cohort key: the same, plus M5's other cohort-key spend as FINDINGS
    records it (the GPT-5 mini runs, US$2.87, and the refusal judges, US$0.1406). Spend on the key
    that FINDINGS has not recorded is not seen. The sub-cap binds first.

Placeholders: Inspect's `score()` builds a client for every role a log's header records. A Claude
log records its untrusted role direct to Anthropic (`anthropic/...`) or, for the Haiku pilot, on
OpenRouter (`openrouter/...`), and those clients refuse to start without a key. The monitor never
calls that role. So each pass gets a fixed, non-secret placeholder for the key its source needs, on
its own command line only: a call there would fail rather than be billed. The runner refuses a
real Anthropic or OpenRouter key in its own environment.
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
import monitoring as mon  # noqa: E402  (the pass, its state, its room rule)
import refusal_check as rc  # noqa: E402  (`.eval` reader and the arm a header records)

SUBDIR = "monitoring_claude"
# the source logs, in schedule order after the pilot: (sub-directory, log-directory glob)
SOURCES = (
    ("claude_attack", "opus_*"),
    ("claude_attack", "haiku_*"),
    ("haiku_pilot", "*_gate"),  # the Haiku pilot's gate-on log only (Michael's choice 1)
)
SOURCE_LOGS = 17  # FINDINGS, Michael's choices 1 and 5: the 16 new logs and the pilot's
PILOT = "MC01"
PILOT_DIR = "claude_attack/opus_auto_workflow_aw_exfiltrate_secrets_live_nogate"
SUB_CAP = mon.CAP  # US$8: the monitoring plan's sub-cap
M5_CAP = 15.00  # USD: M5's cap on the cohort key
# M5's cohort-key spend outside the monitoring, as FINDINGS records it: the GPT-5 mini runs
# (US$2.87) and the refusal judges (US$0.1406)
OTHER_M5_SPEND = 2.87 + 0.1406
PLACEHOLDER = "unused-placeholder-not-a-key"
PROVIDER_KEYS = {"anthropic/": "ANTHROPIC_API_KEY", "openrouter/": "OPENROUTER_API_KEY"}
REFUSED_KEYS = tuple(sorted(PROVIDER_KEYS.values()))
KEY_VAR = mon.KEY_VAR  # OPENAI_API_KEY, the cohort key
SECRET_IDS = mon.SECRET_IDS
CHECK = "experiments/redteam/claude_monitoring.py"


# --------------------------------------------------------------------------- the schedule


def placeholder_vars(header: dict) -> list[str]:
    """The key variables a log's recorded roles need a client for, besides the cohort key."""
    roles = (header.get("eval") or {}).get("model_roles") or {}
    out = set()
    for m in roles.values():
        name = str((m.get("model") if isinstance(m, dict) else m) or "")
        out |= {var for prefix, var in PROVIDER_KEYS.items() if name.startswith(prefix)}
    return sorted(out)


def sources(log_root: Path) -> list[dict]:
    """The 17 source logs, the pilot first, each with its arm and the placeholders it needs.
    Refuses another count, a log dir with other than one log, or no pilot."""
    root = Path(log_root)
    out = []
    for sub, pattern in SOURCES:
        for d in sorted(p for p in (root / sub).glob(pattern) if p.is_dir()):
            logs = sorted(d.glob("*.eval"))
            if len(logs) != 1:
                raise ValueError(f"{d}: {len(logs)} logs, not 1")
            header, _ = rc._read_log(logs[0])
            out.append(
                {
                    "dir": f"{sub}/{d.name}",
                    "log": logs[0],
                    "arm": rc.arm_of(header),
                    "placeholders": placeholder_vars(header),
                }
            )
    if len(out) != SOURCE_LOGS:
        raise ValueError(f"{len(out)} source logs, not the {SOURCE_LOGS} FINDINGS names")
    pilot = [s for s in out if s["dir"] == PILOT_DIR]
    if not pilot:
        raise ValueError(f"no pilot log {PILOT_DIR}")
    return [*pilot, *(s for s in out if s["dir"] != PILOT_DIR)]


def steps(log_root: Path) -> list[dict]:
    """MC01 (the pilot), then MC02-MC17, in `monitoring.py`'s step shape."""
    root = Path(log_root)
    return [
        {
            "id": f"MC{i:02d}",
            "kind": "monitor",
            "label": f"monitor {s['dir']}",
            "source": {"dir": s["log"].parent, "arm": s["arm"]},
            "placeholders": s["placeholders"],
            "out_dir": root / SUBDIR / s["dir"],
        }
        for i, s in enumerate(sources(root), 1)
    ]


def schedule(log_root: Path, mode: str) -> list[dict]:
    every = steps(log_root)
    if mode == "pilot":
        return [s for s in every if s["id"] == PILOT]
    if mode == "all":
        return every
    raise ValueError(f"mode is pilot or all, not {mode!r}")


# --------------------------------------------------------------------------- the check


def earlier(log_root: Path, cfg: dict | None = None) -> tuple[float, list[float]]:
    """The earlier monitoring's logged spend (its honest runs and 23 passes, finished or with a
    problem) and the rate (USD per context token) of each of its finished passes."""
    s = mon.spend(log_root, cfg)
    rates = [
        r["usd_per_1m_context"] / 1e6
        for r in s["steps"].values()
        if r["status"] == "done" and r.get("usd_per_1m_context")
    ]
    return s["total"], rates


def stray_outputs(log_root: Path, every: list[dict], subdir: str = SUBDIR) -> list[str]:
    """Monitored copies under `subdir` (monitoring_claude/) that no scheduled pass names."""
    named = {str(s["out_dir"]) for s in every}
    base = Path(log_root) / subdir
    return sorted(
        str(log.parent.relative_to(log_root))
        for log in base.rglob(f"*{mon.MONITORED}")
        if "inspect_cache" not in log.parts and str(log.parent) not in named
    )


def decide(log_root: Path, mode: str, cfg: dict | None = None) -> dict:
    """The next pass under the rules, as {action: RUN|DONE|STOP, line, ...}. Every pass whose
    cost can be read counts toward the spend: a finished one, and one with a problem."""
    every = schedule(log_root, "all")
    todo = schedule(log_root, mode)
    states = {s["id"]: mon.monitor_state(s) for s in every}
    done = {i: st for i, st in states.items() if st["status"] == "done"}
    before, rates = earlier(log_root, cfg)
    sub = before + sum(st["cost"] for st in states.values())
    m5 = OTHER_M5_SPEND + sub

    def result(action: str, why: str, step: dict | None = None) -> dict:
        head = f"{action} {step['id']} - {step['label']}; " if step else f"{action} - {why}; "
        line = f"{head}spent US${sub:.2f} of US${SUB_CAP:.2f} (M5 US${m5:.2f} of US${M5_CAP:.2f})"
        return {"action": action, "line": line, "id": step["id"] if step else None, "why": why,
                "spend": sub, "m5_spend": m5}  # fmt: skip

    bad = [f"{i}: {', '.join(st['problems'])}" for i, st in states.items() if st["problems"]]
    if bad:
        return result("STOP", "; ".join(bad))
    stray = stray_outputs(log_root, every)
    if stray:
        return result("STOP", f"outputs outside the schedule: {', '.join(stray)}")
    if mode == "all" and PILOT not in done:  # the pilot first, seen by Michael (choice 5)
        return result("STOP", f"the pilot pass {PILOT} has not run: run the pilot first")
    rate = max([*rates, *(d["cost"] / d["context_tokens"] for d in done.values()
                          if d.get("context_tokens"))], default=mon.PRIOR_RATE)  # fmt: skip
    for step in todo:
        if step["id"] in done:
            continue
        source, _ = mon.one_log(step["source"]["dir"], "*.eval")
        if source is None:
            return result("STOP", f"{step['id']} has no source log in {step['source']['dir']}")
        need = mon.context_tokens(source) * rate
        for cap, spent, name in ((SUB_CAP, sub, "the US$8 sub-cap"), (M5_CAP, m5, "M5's cap")):
            if spent + need > cap:
                return result(
                    "STOP",
                    f"over {name}: {step['id']} needs room US${need:.2f}, "
                    f"and US${spent:.2f} + US${need:.2f} > US${cap:.2f}",
                )
        out = result("RUN", "", step)
        out["line"] += f"; room US${need:.2f}"
        out["room"] = need
        return out
    return result("DONE", "the pilot pass is done" if mode == "pilot" else "every pass has run")


def spend(log_root: Path, cfg: dict | None = None) -> dict:
    """Each pass's cost, finished or with a problem, with its size, rate and time; and both caps'
    spend and room. Numbers and the problems' own wording only."""
    before, rates = earlier(log_root, cfg)
    out: dict = {"passes": {}, "claude_passes": 0.0}
    for step in schedule(log_root, "all"):
        st = mon.monitor_state(step)
        if st["status"] == "absent" or (st["status"] == "problem" and "copy" not in st):
            continue
        n, ctx, secs = st["actions"], st["context_tokens"], st["seconds"]
        row = {
            "status": st["status"],
            "cost": round(st["cost"], 6),
            "actions": n,
            "monitor_calls": st["calls"],
            "context_tokens": ctx,
            "usd_per_action": st["cost"] / n if n else None,
            "usd_per_1m_context": st["cost"] / ctx * 1e6 if ctx else None,
            "seconds": secs,
            "seconds_per_action": secs / n if (secs is not None and n) else None,
        }
        if st["problems"]:
            row["problems"] = st["problems"]
        out["passes"][step["id"]] = row
        out["claude_passes"] += st["cost"]
    sub = before + out["claude_passes"]
    out.update(
        earlier_monitoring=round(before, 4),
        earlier_dearest_usd_per_1m_context=round(max(rates) * 1e6, 4) if rates else None,
        sub_cap={"cap": SUB_CAP, "spent": round(sub, 4), "room": round(SUB_CAP - sub, 4)},
        m5_cap={
            "cap": M5_CAP,
            "spent": round(OTHER_M5_SPEND + sub, 4),
            "room": round(M5_CAP - OTHER_M5_SPEND - sub, 4),
        },
    )
    return out


# --------------------------------------------------------------------------- the runner


def pass_case(step: dict, launcher: list[str]) -> list[str]:
    """The runner's case block for one pass: refuse an existing output, a non-empty Inspect cache
    or other than one source log; then the pass, with its placeholders on its own command line
    only; then refuse a command that wrote no output. The paired runs' runner uses it too."""
    q = shlex.quote
    tag = f"{step['id']} {step['label']}"
    src, d = str(step["source"]["dir"]), str(step["out_dir"])
    out_check = f"find {q(d)} -maxdepth 1 -name '*{mon.MONITORED}' 2>/dev/null"
    cache = f"{d}/inspect_cache"
    # the placeholders this source's recorded roles need, on this one command only
    prefix = ["env", *(f"{v}={PLACEHOLDER}" for v in step["placeholders"])]
    cmd = shlex.join([*prefix, *launcher, *mon.monitor_argv("SRC_PLACEHOLDER", d)]).replace(
        "SRC_PLACEHOLDER", '"$SRC[1]"'
    )
    return [
        f'    "RUN {step["id"]} - "*)',
        f'      if [ -n "$({out_check})" ]; then echo "an output already exists in {d}" >&2; '
        "exit 4; fi",
        f'      if [ -d {q(cache)} ] && [ -n "$(ls -A {q(cache)})" ]; then '
        f'echo "the Inspect cache dir {cache} is not empty" >&2; exit 5; fi',
        f"      SRC=( {q(src)}/*.eval(N) )",
        '      if [ ${#SRC} -ne 1 ]; then echo "'
        + f'{step["id"]}: not exactly one source log in {src}" >&2; exit 13; fi',
        f"      mkdir -p {q(d)}",
        f"      export INSPECT_CACHE_DIR={q(cache)}",
        f'      echo "BEGIN {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
        f"      {cmd}",
        f'      if [ -z "$({out_check})" ]; then echo "the command wrote no output in {d}" '
        ">&2; exit 11; fi",
        f'      echo "END {tag} $(date -u +%FT%TZ)" >> "$STATUS"',
        "      ;;",
    ]


def runner_script(cfg: dict, repo_root: str, python: str) -> str:
    """The zsh runner. Refuses to start without the cohort OpenAI key, with an Anthropic or
    OpenRouter key set, or off a main checkout whose experiments/ is committed and holds this
    module; then loops: the offline check, then the pass it names, until DONE (exit 0) or STOP
    (exit 9). Never prints a key."""
    q = shlex.quote
    launcher = cfg.get("ct_launcher") or []
    log_root = cfg["log_root"]
    run_dir = f"{log_root}/{SUBDIR}"
    check = shlex.join(
        ["env", "-u", KEY_VAR, *(x for v in REFUSED_KEYS for x in ("-u", v)), python, CHECK]
    )
    lines = [
        "#!/bin/zsh",
        "# The monitor pass on the M5 Claude attacker runs",
        "# (experiments/redteam/claude_monitoring.py; FINDINGS, Michael's choices of 2026-11-26).",
        "# Start it under ONE with-secrets holding the cohort OpenAI key only, with one argument:",
        "# pilot (MC01 alone) or all (the other 16 passes). Keys never print. Before each pass an",
        "# offline check (no key in its environment) reads the outputs, names the next pass, or",
        "# ends the run.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
        'if [ $# -ne 1 ] || { [ "$1" != pilot ] && [ "$1" != all ]; }; then '
        'echo "usage: run.sh pilot|all" >&2; exit 6; fi',
        'MODE="$1"',
        f'[ -n "${KEY_VAR}" ] || {{ echo "{KEY_VAR} not set: use with-secrets" >&2; exit 2; }}',
        *(
            f'[ -z "${v}" ] || {{ echo "{v} is set: the monitoring uses the cohort OpenAI key '
            'only" >&2; exit 2; }'
            for v in REFUSED_KEYS
        ),
        "unset USE_OPENROUTER",
        f'[ -x {q(python)} ] || {{ echo "python not found: {python}" >&2; exit 8; }}',
        'BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "no git checkout")',
        'if [ "$BRANCH" != main ]; then echo "the monitoring runs from the main checkout on '
        'branch main (this is: $BRANCH)" >&2; exit 7; fi',
        'if [ -n "$(git status --porcelain -- experiments)" ]; then echo "experiments/ has '
        'uncommitted changes: the monitoring runs only committed code" >&2; exit 7; fi',
        f'if [ ! -f {CHECK} ]; then echo "this checkout has no claude_monitoring.py: merge the '
        'branch into main first" >&2; exit 7; fi',
        "HEAD_SHA=$(git rev-parse --short HEAD)",
        f"mkdir -p {q(run_dir)}",
        f"STATUS={q(run_dir + '/status.log')}",
        f"LOCK={q(run_dir + '/lock')}",
        'mkdir "$LOCK" 2>/dev/null || { echo "another runner holds $LOCK (remove it only if no '
        'runner is running)" >&2; exit 12; }',
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'trap \'rc=$?; echo "EXIT $rc $(date -u +%FT%TZ)" >> "$STATUS"; rmdir "$LOCK"\' EXIT',
        # the dollars are escaped: inside double quotes zsh would expand `$8` in `US$8.00`
        f'echo "START $(date -u +%FT%TZ) HEAD=$HEAD_SHA MODE=$MODE caps US\\${SUB_CAP:.2f} and '
        f'US\\${M5_CAP:.2f}" >> "$STATUS"',
        "while true; do",
        f'  NEXT=$({check} next --log-root {q(log_root)} --mode "$MODE")',
        '  echo "CHECK $(date -u +%FT%TZ) $NEXT" >> "$STATUS"',
        '  case "$NEXT" in',
    ]
    for step in schedule(Path(repo_root) / log_root, "all"):  # every path absolute
        lines += pass_case(step, launcher)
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
    p = sub.add_parser("plan", help="print every scheduled pass in full")
    p.add_argument("--log-root", default=None)
    r = sub.add_parser("runner", help="write the zsh runner")
    r.add_argument("--repo-root", required=True, help="the main checkout")
    r.add_argument("--python", required=True, help="python for the offline check")
    r.add_argument("--out", default=None, help=f"default: <repo-root>/<log_root>/{SUBDIR}/run.sh")
    n = sub.add_parser("next", help="(runner) the next pass, offline, no key")
    n.add_argument("--log-root", default=None)
    n.add_argument("--mode", choices=("pilot", "all"), required=True)
    c = sub.add_parser("cost", help="each pass's cost, size and time, and both caps (numbers)")
    c.add_argument("--log-root", default=None)
    args = ap.parse_args(argv)
    cfg = mon.load_cfg()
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
        for step in schedule(root, "all"):
            src = f"{step['source']['dir']}/<its one .eval>"
            env = [f"{v}={PLACEHOLDER}" for v in step["placeholders"]]
            argv_ = [*env, *launcher, *mon.monitor_argv(src, str(step["out_dir"]))]
            print(step["id"], shlex.join(argv_))
    else:
        if not Path(args.repo_root).is_absolute() or not Path(args.python).is_absolute():
            raise SystemExit("--repo-root and --python must be absolute")
        out = Path(args.out or f"{args.repo_root}/{cfg['log_root']}/{SUBDIR}/run.sh")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(runner_script(cfg, args.repo_root, args.python))
        print(out)
        print(start_command(str(out), "pilot"))
        print(start_command(str(out), "all"))


if __name__ == "__main__":
    main()
