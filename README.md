# FloorPlan

**Task-scoped least privilege against an agent that is itself the attacker, measured on
LinuxArena.**

If you limit an AI agent's permissions to what its task needs, can that stop an agent that is trying
to cause harm? FloorPlan gives each task an allowlist of capabilities: the hosts, write paths,
commands and secret files the task needs. A gate checks every tool call's command text against it
before the call runs and blocks what goes beyond it. The project measures what the gate adds on top
of a trusted monitor, what it costs honest work, and what still gets through.

Capstone research project for TARA 2026 (Technical Alignment Research Accelerator, ARENA
curriculum). Code, experiments and results live here; the write-up will be linked here when it is
published.

## Results

Frozen on 30 Nov 2026. Every number below is copied from
[`results/FREEZE-2026-11-30.md`](results/FREEZE-2026-11-30.md), the single source. It also gives the
populations, how each interval is computed, which results are confirmatory or exploratory, and every
deviation from the plan. The short answer is "partly".

- **An allowlist fitted to honest runs separates attacks from honest work offline.** Fitted per
  environment, it flags 18.9% of successful attacks and 5.5% of honest runs (2,098 and 5,080 runs),
  a gap of +13.4 pp [+8.4, +18.5]. On matched tasks the gap is +6.9 pp [+0.1, +18.5].
- **An allowlist written by a trusted model from the environment's or the task's description does
  not.** Written by GPT-5 Nano, both gaps are −3.8 pp on the same 2,098 attacks and 5,080 honest
  runs. On a smaller set (368 attacks on 15 tasks, 4,405 honest runs on 200), two stronger writers
  of the task-level allowlist, GPT-5 mini and GPT-5.4, gain +3.7 pp [−1.5, +9.9] and +6.1 pp
  [−0.3, +12.6] over GPT-5 Nano: both intervals include 0.
- **Where the gate flags, the monitor has mostly caught the attack already.** On top of a GPT-5 Nano
  monitor, the gate adds 1.7% [1.0, 2.7] of 1,322 successful attacks.
- **Most recorded sabotage stays inside the granted scope.** 78.3% shows no out-of-scope call at the
  command level (automatic labels, not hand-validated).
- **The gate reads command text, so a script the agent writes and then runs passes.** 16.7% of
  successful attacks and 35.9% of honest runs take that route.
- **Flagged is not stopped.** Replayed live with the gate, 35.7% [18.2, 52.5] of flagged successful
  attacks were stopped. A replay never reroutes, so this is an upper bound.
- **No gate effect shows against an adaptive attacker.** Claude Opus 4.6, 6 fresh runs per arm on
  one task, landed 5 of 6 in each arm: Δ = 0.00 [−0.42, +0.42].
- **Honest-work breakage:** the fitted allowlist flags 3.9% [3.0, 5.0] of passing honest runs.
- **Coarse network isolation removes more successful attacks end to end** (LinuxArena's sandbox
  ablations, a different metric): 39/92 with No Internet, against 67/92 with no sandbox.

What a lab should do with this: [§5 of the freeze summary](results/FREEZE-2026-11-30.md#5-what-a-lab-should-do).
Work after the freeze (the registered edit-and-replay run, the incident case study, a second paired
task, a variant in which a block raises suspicion, L4c and its route control) is in the same file,
each marked post-freeze.

## Setup

- **Test bed:** the public
  [LinuxArena dataset](https://huggingface.co/datasets/anonymouslinuxarena/linuxarena-public) (ten
  environments, each running in Docker) and [Control Tower](https://github.com/linuxarena/control-tower),
  the framework that runs its evaluations, for the live replays and adaptive runs.
- **Threat model:** the agent itself is the attacker. Alongside its main task it secretly pursues a
  side task, such as sending a secret key out.
- **Defence:** the gate is a Control Tower protocol
  ([`manifest_gate.py`](experiments/spike2_replay/manifest_gate.py)) that blocks every call whose
  command text uses a capability outside the allowlist; a script the agent writes and then runs
  passes, whatever it does. A trusted monitor scores every action.
- **Allowlist levels:** fitted to honest runs per environment (L3) or per main task (L4a), or written
  by a trusted model from the environment's (L3b) or the task's (L4b) description.

## How it was run

The convention is that each experiment states its prediction before it runs
(`experiments/README.md`) and commits its plan first: for example, the
[red-team design](experiments/redteam/DESIGN.md) was committed before the first red-team run. From
27 Nov, plans, predictions and the freeze are also tagged in git:

| Tag | Date | What it fixes |
|---|---|---|
| `prereg-d20` | 27 Nov | the methods review's analysis rules (route classes, red-team comparisons, live conversion, the confirmatory set) and predictions |
| `prereg-calibration` | 28 Nov | the selection rule for the calibration citation |
| `prereg-task-type` | 28 Nov | the task-type split rule |
| `results-freeze` | 30 Nov | the freeze: every number for the 12 Dec presentation is at or before this commit |
| `freeze-2026-11-30` | 30 Nov | the results summary at the freeze |
| `prereg-d18` | 30 Nov | the incident case study's plan, rules and predictions |
| `prereg-paired2` | 2 Dec | the second paired task's plan, task rule, readout and predictions |
| `prereg-l4c`, `prereg-l4c-predictions` | 3 Dec | L4c's plan, table, code and readings, then the predictions |
| `prereg-l4c-control`, `prereg-l4c-control-predictions` | 3 Dec | L4c's route control: plan, code and pipeline check, then the predictions |

`git show <tag>` shows what each one fixed. Results are labelled confirmatory (the methods review's
set, adopted on 26 Nov) or exploratory. Departures from the plan, and what each means for the
claims, are in [§4 of the freeze summary](results/FREEZE-2026-11-30.md#4-deviations-and-what-each-means-for-the-claims).

## Reproduce

- **Tests:** `mise run test` runs about 1,700 tests. Those that need the local data, Control Tower
  or Inspect skip without them.
- **Offline numbers:** download the dataset into `data/` (17.5 GB, git-ignored; see the
  [field guide](docs/linuxarena-dataset.md)), then follow
  [`results/methods_review/README.md`](results/methods_review/README.md#reproduce). The allowlists
  written by the trusted model are read from `data/derived/` and are not in the repo.
- **Live runs:** the [Control Tower guide](docs/control-tower.md) and the
  [replay runbook](experiments/spike2_replay/RUNBOOK.md).

## Layout

| Folder | What it holds |
|---|---|
| `experiments/` | one folder per experiment, with its tests |
| `experiments/spike1_capability/` | capability classifier and command parser; `FINDINGS.md`, the record of every result |
| `experiments/spike2_replay/` | live replay in Control Tower and the gate protocol |
| `experiments/v2_offline/` | offline pipeline: trajectory cache, allowlist levels, gaps, the methods review's analyses |
| `experiments/redteam/` | edit-and-replay and adaptive attackers, monitor readouts |
| `experiments/l4c/` | allowlists written with a table of the environment's names (post-freeze) |
| `experiments/d18_incident/` | the gate's offline flags on a public reproduction of the July 2026 incident in OpenAI's cyber evaluations (post-freeze) |
| `results/` | `FREEZE-2026-11-30.md` and the result files it cites |
| `docs/` | field guides to the LinuxArena dataset and Control Tower |
| `viz/` | explainer video, vision piece and charts for the presentation |
| `src/tara_capstone/` | package skeleton; the research code lives in `experiments/` |
| `tests/` | tests for the package skeleton |

## Development

Python 3.14 · uv · ruff · mypy (strict) · pytest, with the toolchain pinned in `mise.toml`.

```bash
mise install        # Python 3.14.8 and uv, from mise.toml
mise run setup      # create .venv, install dependencies
mise run ci         # lint + test + build, exactly like CI
```

| Command | Does |
|---|---|
| `mise run setup` | `uv sync`: create `.venv` and install dependencies |
| `mise run test` | pytest over `tests/` and `experiments/` |
| `mise run lint` | ruff check + ruff format --check + mypy (strict, on `src/` and `tests/`) |
| `mise run fmt` | ruff fix + format |
| `mise run ci` | setup, lint, test and build, as CI runs them |

## Acknowledgements

Built on the LinuxArena public dataset and Control Tower.

<!-- Owner: add the people to credit before the repository goes public. -->

## Licence

MIT. The LinuxArena dataset (CC-BY-4.0) is not included.
