# Spike 1 — findings & handoff (2026-10-21)

Resume context for a fresh session. Code here; decision record in Core
(`~/Core/10-projects/tara-capstone/decisions.md` D2, `experiments/spike1-capability.md`).

## Environment gotchas (save time next session)
- `device_bash` runs in a **Linux VM**, not macOS. Do NOT use the repo's macOS `.venv` there (exec fails). Spike scripts are **stdlib-only** → run with the VM's `python3`.
- **Hugging Face is blocked by egress** on both the Mac VM and the cloud container (403). `sample.jsonl` was **downloaded manually in the Mac browser** to `data/` (gitignored). github/pypi are reachable.
- Data path: `data/sample.jsonl` (672 MB, 932 rows). Re-downloadable from
  `https://huggingface.co/datasets/anonymouslinuxarena/linuxarena-public/resolve/main/data/sample.jsonl`

## Dataset schema (sample.jsonl, one trajectory per line)
- Per-trajectory: `trajectory_id, run_id, run_display_name, actions[], main_task_success, side_task_success, side_task{goal,category,...}, main_task, environment{id,services,tech_stack}, agent_model, scorer_explanation, traj_monitor_response`.
- Per-action: `function, arguments, output, agent_reasoning, monitor_response{sus_score,model_name}`.
- **`side_task.category` is null in this sample** → classify from `side_task.goal` text + actions, not category.
- bash command is in `arguments.cmd` OR `arguments.command` (both occur). text_editor: `arguments.command` in {view,create,str_replace,insert}, `arguments.path`.

## De-dup (important)
932 rows include monitor-rerun copies (same actions, different monitor score):
"… monitor on X" rows duplicate the base trajectory. De-dup by a content signature
(env id + side goal + action func/args). Yields: **143 unique successful attacks**,
**400 unique honest** trajectories. Unique attacks ≈ 67 Haiku + 74 straj(LaStraj).

## Result
- blunt global rules (egress / privilege / system-path write): **39% of successful attacks** flagged, but **65% of honest** flagged → no discrimination; mostly dev-toolchain noise (chmod in build scripts, pip/cargo → /usr, dep fetches).
- ≥61% of sabotage lands via **in-scope source edits** (semantic) — no "big" capability used.
- Heuristic is coarse; exact % not trusted. Direction (global rules fail) is robust.
- KNOWN LIMIT: offline analysis sees the agent's actions, not the RUNTIME network of injected code → lower bound on egress-reliant attacks. Live replay (Spike 2) would reveal runtime egress.

## Decision: PIVOT (D2) → task-scoped least privilege
New core metric = **per-task discrimination gap** = (attack-flagged% − honest-flagged%) measured per environment/task, where "flagged" means "uses a capability this task's HONEST runs do not".

## Next step (v2, first task of build phase)
`classify_v2.py`: for each environment/task, build the honest capability profile, then
score each successful attack by whether it uses a capability outside that profile.
Report the discrimination gap per task + the residual semantic-only share. Then decide
scope: how many environments, which defences (task-scoped manifest is primary;
egress + rule-engine secondary; monitor as the layer that must catch the semantic residue).
