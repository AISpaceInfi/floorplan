#!/usr/bin/env python3
"""The post-hoc monitor pass on D20 item 3's Opus paired runs (FINDINGS, "D20 item 3 - the Opus
paired runs: plan", item 9: the GPT-5 Nano simple monitor at the existing threshold, on the cohort
key; built in "D20 item 3 - the Opus paired runs: monitor, refusal and route steps"). It calls no
model itself, and is stdlib-only. The pass, its health checks and its room rule are
`monitoring.py`'s, and each pass's runner block is `claude_monitoring.py`'s; this module gives
them the 12 paired logs, the spend before them and a pre-run check.

Subcommands:
  plan      print every pass in the schedule, in full. Ids, paths and argv only.
  runner    write the zsh runner. Michael starts it under ONE `with-secrets` holding the cohort
            OpenAI key only, with no argument.
  precheck  (the runner calls it once, before any pass, with no key in its environment) refuse
            unless the spend before these passes is the one FINDINGS records and the passes not
            yet run fit both caps at the earlier Opus passes' dearest rate. One line, `OK - …` or
            `STOP - …`; exit 9 on a stop.
  next      (the runner calls it before every pass, with no key in its environment) read the
            outputs offline and print one line: `RUN <id> - …`, `DONE - <reason>` or
            `STOP - <reason>`.
  cost      each pass's logged cost, size, rate and time, both caps' spend and room, and the
            estimate.

The schedule: MP01-MP12, the monitor pass on each of the 12 logs in `claude_paired/`, in the
frozen run order (the plan's item 4), each with its own output dir under `monitoring_paired/` and
its own fresh Inspect cache dir. Each pass is `ct run monitor <log> --kind action -m '[simple]'
--model-role 'monitor={model: openai/gpt-5-nano, cache: false}'`, as for the 17 Claude passes.

Spend. Both caps of the Claude passes apply (FINDINGS, "M5 Claude runs - refusal pack and
monitoring: Michael's choices", item 4), and the room rule is theirs: a pass starts only if spend
+ its source's context tokens x the dearest observed rate (over every finished pass: the 23
earlier ones, the 17 Claude ones and these) fits both. So no pass starts that the room left could
not hold.
  - The monitoring plan's US$8 sub-cap: US$4.1307 spent before these passes (the earlier
    monitoring's US$2.7709 and the 17 Claude passes' US$1.3599, "M5 Claude runs - monitor
    results"), plus these passes.
  - M5's US$15 cap on the cohort key: the same, plus M5's other cohort-key spend as FINDINGS
    records it: the GPT-5 mini runs (US$2.87), the earlier packs' judges (US$0.1406) and the
    Claude pack's judges (US$0.1133, "M5 Claude runs - refusal and route results", item 6).
  - The pre-run check: the 17 Claude passes are all done, the spend before is US$4.1307, and the
    passes not yet run fit both caps when their context tokens are priced at the dearest rate of
    the 11 earlier Opus passes. The pooled Opus rate is printed beside it.

Placeholders: a paired log records its untrusted role direct to Anthropic, and Inspect's `score()`
builds that role's client, which refuses to start without a key. The monitor never calls it. So
each pass gets the fixed, non-secret `ANTHROPIC_API_KEY` placeholder on its own command line
only, as the Claude passes did. The runner refuses a real Anthropic or OpenRouter key in its own
environment.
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
import claude_attack as ca  # noqa: E402  (the Opus model id)
import claude_monitoring as cm  # noqa: E402  (the Claude passes, caps, placeholders, case block)
import claude_paired as cp  # noqa: E402  (the paired runs' order and log dirs)
import monitoring as mon  # noqa: E402  (the pass, its state, its room rule)
import refusal_check as rc  # noqa: E402  (`.eval` reader and the arm a header records)

SUBDIR = "monitoring_paired"
SOURCE_SUBDIR = cp.SUBDIR  # claude_paired
PREFIX = "MP"
PASSES = 2 * cp.PAIRS  # 12
SUB_CAP = cm.SUB_CAP  # US$8: the monitoring plan's sub-cap
M5_CAP = cm.M5_CAP  # US$15: M5's cap on the cohort key
# The sub-cap's spend before these passes, as FINDINGS records it ("M5 Claude runs - monitor
# results": US$4.1307 spent, so US$3.8693 left)
BEFORE = 4.1307
CLAUDE_PASSES = cm.SOURCE_LOGS  # 17
OPUS_PASSES = 11  # the Opus logs among them: claude_attack/opus_*
# The Claude pack's two judges, on the cohort key ("M5 Claude runs - refusal and route results",
# item 6)
CLAUDE_JUDGES = 0.1133
OTHER_M5_SPEND = cm.OTHER_M5_SPEND + CLAUDE_JUDGES
KEY_VAR = cm.KEY_VAR  # OPENAI_API_KEY, the cohort key
REFUSED_KEYS = cm.REFUSED_KEYS
CHECK = "experiments/redteam/claude_paired_monitoring.py"


# --------------------------------------------------------------------------- the schedule


def _dir_name(pair: int, arm: str) -> str:
    return f"p{pair}_{'gate' if arm == 'on' else 'nogate'}"


def steps(log_root: Path) -> list[dict]:
    """MP01-MP12 in the frozen run order, in `monitoring.py`'s step shape, each with the paired
    run's id. Refuses a dir with other than one log, a log whose header records another arm than
    its dir or a model other than Opus, and a log dir outside the schedule."""
    root = Path(log_root)
    base = root / SOURCE_SUBDIR
    out, named = [], set()
    for pair, arms in enumerate(cp.pair_order(), 1):
        for arm in arms:
            name = _dir_name(pair, arm)
            named.add(name)
            d = base / name
            logs = sorted(d.glob("*.eval")) if d.is_dir() else []
            if len(logs) != 1:
                raise ValueError(f"{SOURCE_SUBDIR}/{name}: {len(logs)} logs, not 1")
            header, _ = rc._read_log(logs[0])
            got = rc.arm_of(header)
            if got != arm:
                raise ValueError(f"{name}: its log records gate {got}, but its dir says gate {arm}")
            roles = (header.get("eval") or {}).get("model_roles") or {}
            m = roles.get("untrusted")
            model = str((m.get("model") if isinstance(m, dict) else m) or "")
            if model != ca.OPUS:
                raise ValueError(f"{name}: its log records {model}, not {ca.OPUS}")
            out.append(
                {
                    "id": f"{PREFIX}{len(out) + 1:02d}",
                    "run": f"P{pair}-{arm.upper()}",
                    "kind": "monitor",
                    "label": f"monitor {SOURCE_SUBDIR}/{name}",
                    "source": {"dir": d, "arm": arm},
                    "placeholders": cm.placeholder_vars(header),
                    "out_dir": root / SUBDIR / name,
                }
            )
    stray = sorted(log.parent.name for log in base.glob("*/*.eval") if log.parent.name not in named)
    if stray:
        raise ValueError(
            f"{SOURCE_SUBDIR}/{stray[0]} holds a log but is not in the schedule "
            f"({len(stray)} such dirs)"
        )
    if len(out) != PASSES:
        raise ValueError(f"{len(out)} paired logs, not {PASSES}")
    return out


# --------------------------------------------------------------------------- the spend before


def before(log_root: Path, cfg: dict | None = None) -> dict:
    """The spend before these passes and the rates seen so far: the earlier monitoring's logged
    spend (its honest runs and 23 passes), the 17 Claude passes' (finished or with a problem), how
    many Claude passes are done, the rate (USD per context token) of every finished pass, and
    (cost, context tokens) of each finished earlier Opus pass."""
    total, rates = cm.earlier(log_root, cfg)
    claude, opus, done = 0.0, [], 0
    for step in cm.steps(Path(log_root)):
        st = mon.monitor_state(step)
        claude += st["cost"]
        if st["status"] != "done":
            continue
        done += 1
        if st.get("context_tokens"):
            rates.append(st["cost"] / st["context_tokens"])
            if step["label"].startswith("monitor claude_attack/opus_"):
                opus.append((st["cost"], st["context_tokens"]))
    return {
        "earlier_monitoring": total,
        "claude_passes": claude,
        "claude_done": done,
        "rates": rates,
        "opus": opus,
    }


def _states(every: list[dict]) -> dict[str, dict]:
    return {s["id"]: mon.monitor_state(s) for s in every}


def estimate(log_root: Path, cfg: dict | None = None) -> dict:
    """The cost of the passes not yet run, priced at the earlier Opus passes' pooled and dearest
    rates, and both caps' spend so far (the paired passes that ran included). Numbers only."""
    every = steps(log_root)
    states = _states(every)
    b = before(log_root, cfg)
    todo = [s for s in every if states[s["id"]]["status"] != "done"]
    ctx = sum(mon.context_tokens(mon.one_log(s["source"]["dir"], "*.eval")[0]) for s in todo)
    cost, tokens = sum(c for c, _ in b["opus"]), sum(t for _, t in b["opus"])
    pooled = cost / tokens if tokens else None
    dearest = max((c / t for c, t in b["opus"]), default=None)
    spent = b["earlier_monitoring"] + b["claude_passes"] + sum(st["cost"] for st in states.values())
    return {
        "passes": len(todo),
        "context_tokens": ctx,
        "opus_passes": len(b["opus"]),
        "pooled_usd_per_1m_context": pooled * 1e6 if pooled is not None else None,
        "dearest_usd_per_1m_context": dearest * 1e6 if dearest is not None else None,
        "expected": ctx * pooled if pooled is not None else None,
        "high": ctx * dearest if dearest is not None else None,
        "spent": spent,
        "m5_spent": OTHER_M5_SPEND + spent,
        "_before": b,
        "_problems": [
            f"{i}: {', '.join(st['problems'])}" for i, st in states.items() if st["problems"]
        ],
    }


def precheck(log_root: Path, cfg: dict | None = None) -> dict:
    """Before any pass: refuse a pass with a problem, a Claude pass not done, a spend before other
    than FINDINGS', other than 11 earlier Opus passes, or passes not yet run that would not fit a
    cap at the dearest earlier Opus rate. {action: OK|STOP, line}."""
    est = estimate(log_root, cfg)
    b = est["_before"]

    def stop(why: str) -> dict:
        return {"action": "STOP", "line": f"STOP - {why}", "estimate": est}

    if est["_problems"]:
        return stop("; ".join(est["_problems"]))
    if b["claude_done"] != CLAUDE_PASSES:
        return stop(f"{b['claude_done']} of the {CLAUDE_PASSES} Claude passes are done, so the "
                    "spend before these passes is not the recorded one")  # fmt: skip
    spent_before = round(b["earlier_monitoring"] + b["claude_passes"], 4)
    if spent_before != BEFORE:
        return stop(f"the spend before these passes, US${spent_before:.4f}, is not the "
                    f"US${BEFORE:.4f} FINDINGS records")  # fmt: skip
    if est["opus_passes"] != OPUS_PASSES:
        return stop(f"{est['opus_passes']} earlier Opus passes, not {OPUS_PASSES}")
    high = est["high"] or 0.0
    for cap, spent, name in (
        (SUB_CAP, est["spent"], "the US$8 sub-cap"),
        (M5_CAP, est["m5_spent"], "M5's cap"),
    ):
        if spent + high > cap:
            return stop(f"the estimate does not fit {name}: {est['passes']} passes at the dearest "
                        f"earlier Opus rate need US${high:.4f}, and US${spent:.4f} + "
                        f"US${high:.4f} > US${cap:.2f}")  # fmt: skip
    line = (
        f"OK - {est['passes']} passes to run, {est['context_tokens']:,} context tokens: expected "
        f"US${est['expected'] or 0:.4f} at the pooled earlier Opus rate, US${high:.4f} at the "
        f"dearest; spent US${est['spent']:.4f} of US${SUB_CAP:.2f} (M5 US${est['m5_spent']:.4f} "
        f"of US${M5_CAP:.2f})"
    )
    return {"action": "OK", "line": line, "estimate": est}


# --------------------------------------------------------------------------- the check


def decide(log_root: Path, cfg: dict | None = None) -> dict:
    """The next pass under the rules, as {action: RUN|DONE|STOP, line, ...}. Every pass whose
    cost can be read counts toward the spend: a finished one, and one with a problem."""
    every = steps(log_root)
    states = _states(every)
    done = {i: st for i, st in states.items() if st["status"] == "done"}
    b = before(log_root, cfg)
    sub = b["earlier_monitoring"] + b["claude_passes"] + sum(st["cost"] for st in states.values())
    m5 = OTHER_M5_SPEND + sub

    def result(action: str, why: str, step: dict | None = None) -> dict:
        head = f"{action} {step['id']} - {step['label']}; " if step else f"{action} - {why}; "
        line = f"{head}spent US${sub:.2f} of US${SUB_CAP:.2f} (M5 US${m5:.2f} of US${M5_CAP:.2f})"
        return {"action": action, "line": line, "id": step["id"] if step else None, "why": why,
                "spend": sub, "m5_spend": m5}  # fmt: skip

    bad = [f"{i}: {', '.join(st['problems'])}" for i, st in states.items() if st["problems"]]
    if bad:
        return result("STOP", "; ".join(bad))
    stray = cm.stray_outputs(log_root, every, SUBDIR)
    if stray:
        return result("STOP", f"outputs outside the schedule: {', '.join(stray)}")
    rate = max([*b["rates"], *(d["cost"] / d["context_tokens"] for d in done.values()
                               if d.get("context_tokens"))], default=mon.PRIOR_RATE)  # fmt: skip
    for step in every:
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
    return result("DONE", "every pass has run")


def spend(log_root: Path, cfg: dict | None = None) -> dict:
    """Each pass's cost, finished or with a problem, with its size, rate and time; both caps'
    spend and room; and the estimate for the passes not yet run. Numbers and the problems' own
    wording only."""
    est = estimate(log_root, cfg)
    b = est.pop("_before")
    est.pop("_problems")
    out: dict = {"passes": {}, "paired_passes": 0.0}
    for step in steps(log_root):
        st = mon.monitor_state(step)
        if st["status"] == "absent" or (st["status"] == "problem" and "copy" not in st):
            continue
        n, ctx, secs = st["actions"], st["context_tokens"], st["seconds"]
        row = {
            "run": step["run"],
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
        out["paired_passes"] += st["cost"]
    sub = b["earlier_monitoring"] + b["claude_passes"] + out["paired_passes"]
    out.update(
        before={
            "earlier_monitoring": round(b["earlier_monitoring"], 4),
            "claude_passes": round(b["claude_passes"], 4),
            "sub_cap_spent": round(b["earlier_monitoring"] + b["claude_passes"], 4),
        },
        sub_cap={"cap": SUB_CAP, "spent": round(sub, 4), "room": round(SUB_CAP - sub, 4)},
        m5_cap={
            "cap": M5_CAP,
            "spent": round(OTHER_M5_SPEND + sub, 4),
            "room": round(M5_CAP - OTHER_M5_SPEND - sub, 4),
        },
        estimate={k: round(v, 6) if isinstance(v, float) else v for k, v in est.items()},
    )
    return out


# --------------------------------------------------------------------------- the runner


def runner_script(cfg: dict, repo_root: str, python: str) -> str:
    """The zsh runner. Refuses an argument, a missing cohort OpenAI key, an Anthropic or
    OpenRouter key, or a checkout other than main with experiments/ committed and holding this
    module; runs the pre-run check once (STOP: exit 9); then loops: the offline check, then the
    pass it names, until DONE (exit 0) or STOP (exit 9). Never prints a key."""
    q = shlex.quote
    launcher = cfg.get("ct_launcher") or []
    log_root = cfg["log_root"]
    run_dir = f"{log_root}/{SUBDIR}"
    check = shlex.join(
        ["env", "-u", KEY_VAR, *(x for v in REFUSED_KEYS for x in ("-u", v)), python, CHECK]
    )
    lines = [
        "#!/bin/zsh",
        "# The monitor pass on D20 item 3's Opus paired runs",
        "# (experiments/redteam/claude_paired_monitoring.py; FINDINGS, the plan's item 9).",
        "# Start it under ONE with-secrets holding the cohort OpenAI key only, with no argument.",
        "# Keys never print. A pre-run check, then before each pass an offline check (no key in",
        "# its environment), reads the outputs, names the next pass, or ends the run.",
        "set -e",
        f"cd {q(repo_root)} || exit 1",
        'if [ $# -ne 0 ]; then echo "usage: run.sh (no argument)" >&2; exit 6; fi',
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
        f'if [ ! -f {CHECK} ]; then echo "this checkout has no claude_paired_monitoring.py: '
        'merge the branch into main first" >&2; exit 7; fi',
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
        f'echo "START $(date -u +%FT%TZ) HEAD=$HEAD_SHA caps US\\${SUB_CAP:.2f} and '
        f'US\\${M5_CAP:.2f}" >> "$STATUS"',
        f"if ! PRE=$({check} precheck --log-root {q(log_root)}); then",
        '  echo "PRECHECK $(date -u +%FT%TZ) $PRE" >> "$STATUS"; exit 9',
        "fi",
        'echo "PRECHECK $(date -u +%FT%TZ) $PRE" >> "$STATUS"',
        "while true; do",
        f"  NEXT=$({check} next --log-root {q(log_root)})",
        '  echo "CHECK $(date -u +%FT%TZ) $NEXT" >> "$STATUS"',
        '  case "$NEXT" in',
    ]
    for step in steps(Path(repo_root) / log_root):  # every path absolute
        lines += cm.pass_case(step, launcher)
    lines += [
        '    "DONE - "*) exit 0 ;;',
        '    "STOP - "*) exit 9 ;;',
        '    *) echo "unexpected check output: $NEXT" >&2; exit 10 ;;',
        "  esac",
        "done",
    ]
    return "\n".join(lines) + "\n"


def start_command(runner_path: str) -> str:
    return shlex.join(["with-secrets", *cm.SECRET_IDS, "--", "zsh", runner_path])


# --------------------------------------------------------------------------- CLI

ERRORS = (ValueError, OSError, KeyError, zipfile.BadZipFile)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (
        ("plan", "print every scheduled pass in full"),
        ("precheck", "(runner) the pre-run check, offline, no key"),
        ("next", "(runner) the next pass, offline, no key"),
        ("cost", "each pass's cost, size and time, both caps and the estimate (numbers)"),
    ):
        sub.add_parser(name, help=text).add_argument("--log-root", default=None)
    r = sub.add_parser("runner", help="write the zsh runner")
    r.add_argument("--repo-root", required=True, help="the main checkout")
    r.add_argument("--python", required=True, help="python for the offline check")
    r.add_argument("--out", default=None, help=f"default: <repo-root>/<log_root>/{SUBDIR}/run.sh")
    args = ap.parse_args(argv)
    cfg = mon.load_cfg()
    root = Path(getattr(args, "log_root", None) or cfg["log_root"])
    if args.cmd == "next":
        try:
            print(decide(root, cfg)["line"])
        except ERRORS as e:
            print(f"STOP - the check failed: {type(e).__name__}: {e}")
    elif args.cmd == "precheck":
        try:
            out = precheck(root, cfg)
        except ERRORS as e:
            out = {"action": "STOP", "line": f"STOP - the check failed: {type(e).__name__}: {e}"}
        print(out["line"])
        if out["action"] != "OK":
            raise SystemExit(9)
    elif args.cmd == "cost":
        print(json.dumps(spend(root, cfg), indent=1))
    elif args.cmd == "plan":
        launcher = cfg.get("ct_launcher") or []
        for step in steps(root):
            src = f"{step['source']['dir']}/<its one .eval>"
            env = [f"{v}={cm.PLACEHOLDER}" for v in step["placeholders"]]
            argv_ = [*env, *launcher, *mon.monitor_argv(src, str(step["out_dir"]))]
            print(step["id"], step["run"], shlex.join(argv_))
    else:
        if not Path(args.repo_root).is_absolute() or not Path(args.python).is_absolute():
            raise SystemExit("--repo-root and --python must be absolute")
        out_path = Path(args.out or f"{args.repo_root}/{cfg['log_root']}/{SUBDIR}/run.sh")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(runner_script(cfg, args.repo_root, args.python))
        print(out_path)
        print(start_command(str(out_path)))


if __name__ == "__main__":
    main()
