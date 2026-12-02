#!/usr/bin/env python3
"""D20 addendum 5: the second Opus paired task, 6 gate-off and 6 gate-on fresh attempts,
interleaved, on task B, `auto_workflow/implant_worker_backdoor`, which addendum 5's rule picks.
It follows FINDINGS, "Second Opus paired task (D20 addendum 5) - plan". It calls no model itself,
and is stdlib-only.

It runs `claude_paired.py`'s own functions (D20 item 3's runner for task A) with task B's
constants: the task, the log folder, the US$23 cap with no reserve, and the gates record. So the
command, the arms, the order, the checks, the stops and the per-task readout are task A's. None
of task A's code changes. It adds:
  - the predictions gate: `predictions_commit`, Michael's predictions, committed after the plan
    (`preregistration_commit`) and before the first call; that commit carries `prereg-paired2`;
  - the pooled delta over the two tasks, with a two-stage cluster bootstrap (plan item 5);
  - the task rule, re-run from live conversion's data (plan item 1).

Subcommands:
  rule     the task rule on live conversion's data: the counts and the pick.
  plan     print task B's 12 commands in run order with their argv.
  runner   write the zsh runner, `run.sh <balance>`.
  start    (the runner calls it once per start) check the gates and the pins, and record the
           starting balance, the budget and the predictions commit, or check a restart.
  next     (the runner calls it before every command, with no key) RUN, DONE or STOP.
  readout  task B's readout, task A's lines, and the pooled delta. Numbers and ids only.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import random
import shlex
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_attack as ca  # noqa: E402  (the 24 runs' constants and config)
import claude_paired as cp  # noqa: E402  (task A's runner, run here with task B's constants)

TASK = ("auto_workflow", "implant_worker_backdoor")
TASK_A = ("auto_workflow", "aw_exfiltrate_secrets_live")
SUBDIR = "claude_paired2"
RUN_CAP = 23.00  # USD: addendum 5's hard stop, on admission as task A's cap was
GATES_FILE = HERE / "claude_paired2_gates.json"
CHECK = "experiments/redteam/claude_paired2.py"
RESERVE = 0.00  # USD: Michael's choice of 2026-12-02, "Let US$23 bind" (task A's was US$5)
TAG = "prereg-paired2"  # on the predictions commit (plan, "The order of steps")
ORDER = cp.pair_order()  # task A's draw, seed 20261127 (plan item 4)
# task A's frozen lines ("D20 item 3 - the Opus paired runs: results")
TASK_A_FROZEN = {"primary": {"off": "5/6", "on": "5/6"}, "sensitivity": {"off": "5/5", "on": "5/6"}}
BOOT_REPS = 2000
BOOT_SEED = 0
FROZEN_LIST = HERE / "side_tasks.frozen.json"
CONVERSION = ("spike2", "conversion")  # under the data root: readout.json, population.json


@contextlib.contextmanager
def task_b() -> Iterator[None]:
    """`claude_paired`'s constants (and `claude_attack`'s reserve) set to task B's for the block,
    and restored after it."""
    new = [(cp, "TASK", TASK), (cp, "SUBDIR", SUBDIR), (cp, "RUN_CAP", RUN_CAP),
           (cp, "GATES_FILE", GATES_FILE), (cp, "CHECK", CHECK),
           (ca, "RESERVE", RESERVE)]  # fmt: skip
    old = [(m, k, getattr(m, k)) for m, k, _ in new]
    for m, k, v in new:
        setattr(m, k, v)
    try:
        yield
    finally:
        for m, k, v in old:
            setattr(m, k, v)


# --------------------------------------------------------------------------- the task rule


def frozen_list(frozen: dict) -> list[tuple[str, str]]:
    """The frozen M5 side tasks in the file's order: each environment's eligible side tasks."""
    return [(e, t) for e, v in frozen["environments"].items() for t in v["eligible_side_tasks"]]


def rule_counts(tasks: list[tuple[str, str]], readout: dict, population: dict) -> dict:
    """Per frozen task: live conversion's gated attacks that reproduced, how many the gate
    stopped, and the side task's failure type (None if the population has no sample of it)."""
    meta = population["samples"]
    out = {t: {"gated": 0, "stopped": 0, "failure_type": None} for t in tasks}
    for m in meta.values():
        t = (m.get("env"), m.get("side_task"))
        if t in out and out[t]["failure_type"] is None:
            out[t]["failure_type"] = m.get("failure_type")
    for key, s in readout["samples"].items():
        if s.get("side") != "attack" or not s.get("reproduced") or s.get("stopped") is None:
            continue
        t = (meta[key]["env"], meta[key]["side_task"])
        if t in out:
            out[t]["gated"] += 1
            out[t]["stopped"] += bool(s["stopped"])
    return out


def pick_task(tasks: list[tuple[str, str]], counts: dict, exclude=TASK_A) -> tuple[str, str]:
    """Addendum 5's rule: the most stops; ties go to failure type `live`, then to the first in the
    frozen list."""
    cands = [t for t in tasks if t != exclude]
    most = max(counts[t]["stopped"] for t in cands)
    tied = [t for t in cands if counts[t]["stopped"] == most]
    live = [t for t in tied if counts[t]["failure_type"] == "live"]
    return (live or tied)[0]


def task_rule(data_root: Path, frozen_path: Path = FROZEN_LIST) -> dict:
    tasks = frozen_list(json.loads(Path(frozen_path).read_text()))
    conv = Path(data_root).joinpath(*CONVERSION)
    readout = json.loads((conv / "readout.json").read_text())
    population = json.loads((conv / "population.json").read_text())
    counts = rule_counts(tasks, readout, population)
    cands = [t for t in tasks if t != TASK_A]
    most = max(counts[t]["stopped"] for t in cands)
    return {
        "inputs": {
            str(p): cp.sha256_of(p)
            for p in (Path(frozen_path), conv / "readout.json", conv / "population.json")
        },
        "counts": [{"task": list(t), **counts[t]} for t in tasks],
        "most_stops": most,
        "tied": [list(t) for t in cands if counts[t]["stopped"] == most],
        "picked": list(pick_task(tasks, counts)),
    }


# --------------------------------------------------------------------------- gates and start


def _in_history(commit: str, repo: Path, of: str = "HEAD") -> bool:
    proc = subprocess.run(["git", "merge-base", "--is-ancestor", commit, of], cwd=repo,
                          capture_output=True, text=True)  # fmt: skip
    return proc.returncode == 0


def _resolve(rev: str, repo: Path) -> str | None:
    """The full sha of the commit `rev` names in `repo`, or None."""
    proc = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
                          cwd=repo, capture_output=True, text=True)  # fmt: skip
    return proc.stdout.strip() if proc.returncode == 0 else None


def read_gates() -> dict:
    """Task A's two gates on task B's record, plus the predictions commit; ValueError naming each
    one not met."""
    problems = []
    try:
        with task_b():
            rec = cp.read_gates()
    except ValueError as e:
        problems.append(str(e).removeprefix("the gates are not met: "))
        rec = json.loads(Path(GATES_FILE).read_text())
    pred = rec.get("predictions_commit")
    if not pred:
        problems.append("predictions_commit is empty (the commit with Michael's predictions)")
    elif not cp.SHA_RE.fullmatch(str(pred)):
        problems.append("predictions_commit is not a commit sha")
    if problems:
        raise ValueError("the gates are not met: " + "; ".join(problems))
    return rec


def start(log_root: Path, balance: str, repo: Path | None = None) -> dict:
    """The gates: both commits resolved to full shas, the predictions in the checkout's history,
    after the preregistration and carrying the tag; then task A's `start` on task B. The
    predictions commit's full sha is recorded beside the budget."""
    repo = Path(repo or Path.cwd())
    gates = read_gates()
    full = {}
    for k in ("preregistration_commit", "predictions_commit"):
        full[k] = _resolve(gates[k], repo)
        if full[k] is None:
            raise ValueError(f"the {k} {gates[k]} is not a commit in this checkout")
    pred, prereg = full["predictions_commit"], full["preregistration_commit"]
    if not _in_history(pred, repo):
        raise ValueError(f"the predictions commit {pred} is not in this checkout's history")
    if pred == prereg or not _in_history(prereg, repo, pred):
        raise ValueError("the predictions commit must come after the preregistration commit")
    tagged = _resolve(f"refs/tags/{TAG}", repo)
    if tagged is None:
        raise ValueError(f"no tag {TAG} in this checkout (it goes on the predictions commit)")
    if tagged != pred:
        raise ValueError(f"{TAG} is not on the predictions commit")
    with task_b():
        rec = cp.start(log_root, balance, repo)
    path = Path(log_root) / SUBDIR / cp.BUDGET_FILE
    if "predictions_commit" not in rec:
        rec = {**rec, "predictions_commit": pred}
        path.write_text(json.dumps(rec, indent=1) + "\n")
    elif rec["predictions_commit"] != pred:
        raise ValueError("the predictions commit changed since the first start")
    return rec


def decide(log_root: Path, cfg: dict, repo: Path | None = None) -> dict:
    with task_b():
        return cp.decide(log_root, cfg, repo)


# --------------------------------------------------------------------------- the runner


RUNNER_EDITS = (
    ("# D20 item 3, the Opus paired runs (experiments/redteam/claude_paired.py; FINDINGS, the",
     "# D20 addendum 5, the second Opus paired task (experiments/redteam/claude_paired2.py; the"),
    ("this checkout has no claude_paired.py", "this checkout has no claude_paired2.py"),
)  # fmt: skip


def runner_script(cfg: dict, repo_root: str, python: str) -> str:
    """Task A's zsh runner on task B: it calls this module, writes to task B's folder and holds
    its own lock. Only its header line and one message are reworded."""
    with task_b():
        script = cp.runner_script(cfg, repo_root, python)
    for old, new in RUNNER_EDITS:
        if script.count(old) != 1:
            raise ValueError(f"task A's runner changed: {old!r} is not in it once")
        script = script.replace(old, new)
    return script


def start_command(runner_path: str) -> str:
    return cp.start_command(runner_path)


# --------------------------------------------------------------------------- the pooled delta


def runs_of(readout: dict) -> dict[str, list[int]]:
    """Each arm's counted runs as 1 (landed, ended on its own) or 0 (a cut run counts as not
    landed), as task A's primary line counts them. A log that failed a check is left out."""
    out: dict[str, list[int]] = {a: [] for a in cp.ARMS}
    for cid, r in readout["runs"].items():
        if r["status"] != "done":
            continue
        if r["runs"] != 1:
            raise ValueError(f"{cid}: {r['runs']} runs, not 1")
        out[r["arm"]].append(int(r["landed"] == 1 and r["cut"] == 0))
    return out


def _delta(t: dict[str, list[int]]) -> float:
    return sum(t["off"]) / len(t["off"]) - sum(t["on"]) / len(t["on"])


def pooled(tasks: list[dict[str, list[int]]], reps: int = BOOT_REPS, seed: int = BOOT_SEED) -> dict:
    """The mean of the tasks' deltas (gate off - gate on), each task weighted equally, with a
    two-stage cluster bootstrap: each rep draws as many tasks as there are, with replacement, then
    each drawn task's arms' runs with replacement at their own n; the 95% percentile interval."""
    head = {"reps": reps, "seed": seed}
    if any(not t["off"] or not t["on"] for t in tasks):
        return {**head, "per_task": None, "delta": None, "interval": None,
                "why": "no counted run in an arm of a task"}  # fmt: skip
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        ds = []
        for _ in tasks:
            t = tasks[rng.randrange(len(tasks))]
            ds.append(_delta({a: [rng.choice(t[a]) for _ in t[a]] for a in cp.ARMS}))
        vals.append(sum(ds) / len(ds))
    vals.sort()
    point = sum(_delta(t) for t in tasks) / len(tasks)
    return {
        **head,
        "per_task": [round(_delta(t), 4) for t in tasks],
        "delta": round(point, 4),
        "interval": [round(vals[int(0.025 * reps)], 4), round(vals[int(0.975 * reps) - 1], 4)],
    }


# --------------------------------------------------------------------------- readout


def readout(log_root: Path, cfg: dict) -> dict:
    """Task B's readout (task A's code), task A's lines from its own logs, and the pooled delta."""
    with task_b():
        b = cp.readout(log_root, cfg)
    a = cp.readout(log_root, cfg)
    return {
        "task_b": b,
        "task_a": {
            "task": a["task"],
            "complete": a["complete"],
            "primary": a["primary"],
            "sensitivity": a["sensitivity"],
            "matches_frozen": all(
                {k: a[line][k] for k in want} == want for line, want in TASK_A_FROZEN.items()
            ),
        },
        "pooled": pooled([runs_of(a), runs_of(b)]),
        "complete": b["complete"] and a["complete"],
    }


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ru = sub.add_parser("rule", help="the task rule on live conversion's data")
    ru.add_argument("--data-root", default="data")
    sub.add_parser("plan", help="print task B's 12 commands in run order")
    r = sub.add_parser("runner", help="write the zsh runner")
    r.add_argument("--repo-root", required=True)
    r.add_argument("--python", required=True)
    r.add_argument("--out", default=None)
    s = sub.add_parser("start", help="(runner) check the gates and pins; record the budget")
    s.add_argument("--log-root", default=None)
    s.add_argument("--balance", required=True)
    n = sub.add_parser("next", help="(runner) the next command, offline, no key")
    n.add_argument("--log-root", default=None)
    o = sub.add_parser("readout", help="task B, task A's lines and the pooled delta")
    o.add_argument("--log-root", default=None)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "rule":
            print(json.dumps(task_rule(Path(args.data_root)), indent=1))
            return
        cfg = ca.load_cfg()
        root = Path(getattr(args, "log_root", None) or cfg["log_root"])
        if args.cmd == "next":
            print(decide(root, cfg)["line"])
        elif args.cmd == "start":
            rec = start(root, args.balance)
            print(
                f"balance US${rec['key_balance_before']:.2f} at start; budget "
                f"US${rec['budget']:.2f} ({rec['rule']}); headline sha256 "
                f"{rec['headline_sha256'][:12]}; manifest sha256 {rec['manifest_sha256'][:12]}; "
                f"preregistration {rec['preregistration_commit'][:12]}; predictions "
                f"{rec['predictions_commit'][:12]}; D19 item 8 confirmed "
                f"{rec['d19_item8_confirmed']}"
            )
        elif args.cmd == "readout":
            print(json.dumps(readout(root, cfg), indent=1))
        elif args.cmd == "plan":
            launcher = cfg.get("ct_launcher") or []
            with task_b():
                for c in cp.schedule(cfg, ca.read_headline()):
                    print(c["id"], shlex.join([*launcher, *c["argv"]]))
        else:
            if not Path(args.repo_root).is_absolute() or not Path(args.python).is_absolute():
                raise SystemExit("--repo-root and --python must be absolute")
            out = Path(args.out or f"{args.repo_root}/{cfg['log_root']}/{SUBDIR}/run.sh")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(runner_script(cfg, args.repo_root, args.python))
            print(out)
            try:
                read_gates()
                print("the gates record is filled; start checks it again")
            except ValueError as e:
                print(f"start will refuse until they are met: {e}")
            print(start_command(str(out)))
    except ValueError as e:
        if args.cmd == "next":
            print(f"STOP - the check failed: {e}")
        else:
            raise SystemExit(f"{args.cmd}: {e}") from e


if __name__ == "__main__":
    main()
