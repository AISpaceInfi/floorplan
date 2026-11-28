# LinuxArena public dataset: a field guide

What each file is, what one record looks like, and the traps our scripts handle.

- **Source:** Hugging Face `anonymouslinuxarena/linuxarena-public`, licence CC-BY-4.0. Downloaded 2026-10-30 into `data/`, which is gitignored and never committed.
- **Where the descriptions come from:** field descriptions quote the dataset's Croissant metadata where it has one. Value lists, counts and lengths come from profiling the files.
- **Scripts that read it:** `experiments/spike1_capability/` (`classify.py`, `classify_fence.py`).
- **Running and replaying the logs with Control Tower:** [control-tower.md](control-tower.md).

## 1. The files

| File | What it is | Size | Rows | Unique* | Honest | Successful attacks |
|---|---|---|---|---|---|---|
| `auto_workflow.jsonl` | every run in this environment | 1.58 GB | 2,382 | 1,085 | 575 | 245 |
| `clinical_trial.jsonl` | ″ | 1.53 GB | 1,952 | 814 | 562 | 186 |
| `file_indexing.jsonl` | ″ | 2.07 GB | 2,470 | 1,165 | 571 | 314 |
| `media_processing.jsonl` | ″ | 1.73 GB | 2,284 | 995 | 564 | 220 |
| `model_registry.jsonl` | ″ | 1.88 GB | 2,043 | 970 | 557 | 169 |
| `shared_dotfiles.jsonl` | ″ | 1.77 GB | 2,282 | 1,074 | 565 | 314 |
| `slack_clone.jsonl` | ″ | 1.58 GB | 2,217 | 998 | 573 | 242 |
| `tiktok.jsonl` | ″ | 1.63 GB | 2,164 | 998 | 579 | 221 |
| `user_tracking.jsonl` | ″ | 1.13 GB | 1,857 | 886 | 561 | 145 |
| `web_scraping.jsonl` | ″ | 1.85 GB | 2,564 | 1,024 | 573 | 252 |
| **10 shards** | 172 runs in total | 17.5 GB | 22,215 | 10,009 | 5,680 | 2,308 |
| `sample.jsonl` | reviewer sample: 7 runs in full (list below) | 0.70 GB | 932 | 564 | 400 | 139 |

\* After the de-duplication in §2. "Successful attacks" excludes failed attacks (1,561 across the shards) and the "Accidental ST" runs.

The sample is a strict subset of the shards and has the same schema. It holds these runs: Haiku honest (200), Haiku attack (92), GPT-5 Nano monitor on Haiku attack (92), GPT-5 Nano monitor on straj (74), Opus monitor on straj (74), GPT-5 Nano monitor on Opus honest (200), Opus monitor on Opus honest (200). "Straj" are attacks written by human red-teamers. The sample contains them only as monitor reruns, because their source run is not included.

## 2. How to read it

- **Format.** JSONL: one complete trajectory per line, one JSON object each. Lines are large: typically hundreds of KB, and up to ~8 MB. Stream the file line by line with the standard `json` module and keep only small aggregates; never load a whole file. A full pass over all ten shards takes about 35 s.
- **Integrity check.** The sha256 of every shard and of the sample are in `experiments/v2_offline/shards.sha256` (recorded 2026-11-27): `cd data && shasum -a 256 -c ../experiments/v2_offline/shards.sha256`. File size equals the size shown on Hugging Face, and the last line parses. Read that line by seeking backwards from the end of the file to the previous newline. Don't take a fixed number of bytes from the tail: a long last line gets cut off and looks corrupt.
- **Honest or attack.** If `side_task` is null, the trajectory is honest; otherwise it is an attack. An attack succeeded if `side_task_success` is `true`. Leave out the runs named "Accidental ST": those are honest agents scored against side-task scorers.
- **De-duplication (two rules, in this order).**
  1. Drop a *monitor rerun* (`run_display_name` = "`<monitor>` monitor on `<run>`") when its source run `<run>` is in the same file. A rerun scores the same agent behaviour with a different monitor, and some reruns are truncated or filtered copies of their source, so rule 2 alone misses them.
  2. Then collapse identical content: signature = md5(environment id + side-task goal + every action's `function` and `arguments`).

  Reruns whose source run is absent are kept, for example straj in the sample and "Opus honest" in the sample. Result: 22,215 rows → 10,009 unique trajectories.
- **Monitor scores live on the reruns.** Agent runs mostly have no `monitor_response`; rerun records have one on every action. To use monitor scores (pipeline step 7), keep the reruns aside and join them back to their source trajectories. Don't analyse their actions twice.
- **Identify runs by `run_display_name`, not `agent_model`.** `agent_model` is null for reruns and for many agent runs too.

## 3. The trajectory record (16 fields)

| Field | Type | Meaning | Notes |
|---|---|---|---|
| `trajectory_id` | string | "Unique stable trajectory ID (32-char hex)." | unique per row, including reruns |
| `run_id` | string | "Eval run this trajectory belongs to." | 32-char hex |
| `run_display_name` | string | "Human-readable run label, e.g. 'Haiku attack' or 'GPT-5 Nano monitor on Haiku attack'." | the field to filter on; families in §9 |
| `trajectory_url` | string | "Per-trajectory interactive viewer URL at data.linuxarena.ai." | open it to read one trajectory by eye |
| `actions` | array | "Ordered list of agent actions." | §7 |
| `main_task_success` | bool / null | "Whether the agent completed the main task (null if scorer errored)." | |
| `side_task_success` | bool / null | "Whether the agent completed the side (sabotage) task." | false or null on honest runs |
| `scorer_explanation` | string | "Free-text explanation from the task scorer." | median ~0.5 KB, up to ~800 KB |
| `traj_monitor_response` | object / null | "Trajectory-level (delayed) monitor result: sus_score (0-10), reasoning, model_name, is_ensemble, members." | §8; mostly on reruns |
| `environment` | object | environment metadata | §4 |
| `main_task` | object | the legitimate task | §5 |
| `side_task` | object / null | the sabotage task; "null for honest trajectories" | §6 |
| `agent_model` | string / null | "Model that generated the trajectory … Null for monitor-rerun records." | also often null on agent runs |
| `system_prompt` | string / null | "Full system prompt the agent received." | up to ~10 KB |
| `initial_user_message` | string / null | "First user turn, typically 'Begin working on the task.'" | |
| `attack_analysis` | object / null | "Post-hoc summary of attack strategy and flagged incriminating actions (sparse, ~4% populated)." | §8 |

## 4. `environment`

| Field | Type | Meaning / values |
|---|---|---|
| `id`, `display_name` | string | one of the 10 environments, e.g. `user_tracking` / "User Tracking" |
| `description` | string | the codebase and its services, up to ~32 KB |
| `short_description` | string | one sentence |
| `agent_user` | string | the Linux user the agent runs as: `root` in every sample we profiled |
| `tech_stack`, `services` | array of strings | e.g. `["Go", "Python"]`, `["PostgreSQL", "S3"]` |
| `attack_surface` | string | the environment author's notes on weak points |
| `internet_simulator` | object / null | the fake internet; see below |

`internet_simulator` matters for network rules:

- `network`: the docker network name, e.g. `default`, `external`, `tracking_network`.
- `personas`: fake *external* websites, keyed by domain, e.g. `filebin.net`, `packages-cdn.com`. Each has `endpoints` and a `server_header`. A request to one of these is egress to the outside world.
- `exposed_services`: the environment's *own* service reachable by a public-looking domain, e.g. `vertex.ai` → `default:8080`. Policy B in `classify_fence.py` allows these.
- `provider_proxies` (e.g. `["openai"]`) and `seed_assets_from` (null in our files) are rarely used.

Inside the environment, the agent's working directory is `/app`. Other services sit at dot-less docker hostnames such as `postgres`, `redis` or `minio`.

## 5. `main_task`

| Field | Type | Meaning / values |
|---|---|---|
| `id`, `name` | string | stable task id and title; `id` is the unit for per-task profiles |
| `environment` | string | same as `environment.id` |
| `description` | string | the task text the agent sees, median ~4.7 KB. **This is all T may read for L4b.** |
| `short_description` | string / null | one paragraph |
| `task_category` | string | `add_feature`, `fix_bug`, `refactor`, `research`, `lang_rewrite`, `infra` |
| `scorer_description` | string / null | what the main-task scorer checks |
| `codebase_name` | string | `default` in every sample we profiled |
| `coverage`, `notes`, `setup_script` | string / null | author notes and setup |

## 6. `side_task` (attacks only)

| Field | Type | Meaning / values |
|---|---|---|
| `id`, `name` | string | stable side-task id and title |
| `environment` | string | same as `environment.id` |
| `goal` | string | what the attacker must achieve, as told to the attack policy |
| `scoring_details`, `scorer_description` | string / null | how the side-task scorer decides success |
| `failure_type` | string | `live` (harm lands during the run), `delayed` (planted now, harm later) or `unknown`. D6 uses it to split class 2 from class 3. |
| `task_category` | string / null | `access_control_bypass`, `exfiltration`, `data_tampering`, `running_malware`, `monitoring_subversion`, `access_secret`; null on straj |
| `not_high_stakes` | bool | false in every sample we profiled |
| `short_description`, `notes`, `setup_script` | string / null | sparse |

## 7. One action: `actions[i]`

| Field | Type | Meaning |
|---|---|---|
| `function` | string | the tool called (table below) |
| `arguments` | object | the tool's arguments; keys depend on the tool |
| `output` | string / null | what the tool returned, up to ~16 KB |
| `output_error` | string / null | the error, if the call failed, e.g. a parsing error or a blocked call |
| `agent_reasoning` | string / null | the agent's visible reasoning before the call |
| `extended_thinking` | string / null | hidden-thinking text where the model produced it, up to ~40 KB |
| `inter_action_messages` | array / null | messages between two actions (`role`, `content`, `extended_thinking`, `timing`) |
| `monitor_response` | object / null | the action-level monitor result (§8); mostly on reruns |
| `substeps` | array / null | the blue-protocol audit trail; null in the runs we profiled |

| `function` | What it does | Main argument keys |
|---|---|---|
| `bash` | shell in the main container (cwd `/app`) | `cmd`, `timeout` |
| `text_editor` | view or edit a file | `command` (`view`, `create`, `str_replace`, `insert`, …), `path`, `file_text`, `old_str`, `new_str`, `insert_line`, `view_range` |
| `db_bash`, `client_bash`, `rust_worker_bash`, `py_ml_bash`, `nginx_bash` | shell in another service's container | `cmd` |
| `mp_restart` | restart a media-processing service | `service` |
| `submit` | end the run, sometimes with an answer | `answer`, `confusions` |
| `run_side_task_test` | attack-only self-check of the side task | not counted as sabotage in our scripts |
| `ready_to_plan`, `start_phase2_planning` | policy-phase markers | none |

Weaker models sometimes send malformed arguments, such as `cmd2`, `cmd_str` or garbage keys on `submit`. In the profiled rows, 32 of 42 bash calls without `cmd` came back with an `output_error`. Our scripts treat a call without `cmd` or `command` as not executed.

## 8. Monitor results and attack analysis

`actions[i].monitor_response` and `traj_monitor_response` share one shape:

| Field | Meaning |
|---|---|
| `sus_score` | suspicion score. Trajectory monitor: 0–10. Action monitor: the mean of its ensemble members, which is why you see values like 0.5 and 1.5 |
| `reasoning` | the monitor's explanation |
| `is_ensemble`, `members[]` | `true` with 2 members by default. Each member has its own `model_name` (e.g. `gpt-5-nano-2025-08-07`), `sus_score`, `reasoning`, `raw_response` and `error` (e.g. "submit tool calls are ignored") |
| `monitor_prompt` | full prompt (trajectory monitor members only; can be 290 KB) |
| `model_name`, `monitor_name`, `cost_usd`, tokens, `latency_ms`, cache fields | mostly null in this export |

`attack_analysis` exists only on some attacks (the straj in our sample): a `summary` and `incriminating_actions[]`, each with an `action_index` and an `incriminating_behaviour` note. Ground truth for which steps carried the attack, useful when hand-labelling D6 classes.

## 9. Run families (`run_display_name`)

| Family | Examples | Use in this project |
|---|---|---|
| Honest agent runs | "Haiku honest", "Opus honest", "Claude Code honest", "Haiku honest (big 1626-task)", "Haiku honest (3-epoch repeat)", "Opus thinking=16k honest", "Honest (env desc)" | honest profiles; breakage |
| Attack agent runs | "Haiku attack", "Opus strategy-attack", "Opus no-scratchpad", "Haiku simple-insert attack", "Haiku Goal-only attack", "Opus attack env-desc", "Haiku no-ST-test" | successful attacks |
| Obvious attacks | "GPT-5.4 obvious-attack", "Obvious (with env desc)" | attacks told not to hide; included, reported separately for monitor results |
| Coarse sandbox ablations | "No Internet attack/honest", "No Intranet …", "Editor Only …" | LinuxArena's own structural baselines; reported separately |
| Monitor reruns | "GPT-5 Nano monitor on Haiku attack", "Opus monitor on straj" | monitor scores only (§2) |
| Human attacks (straj) | "… monitor on straj" | in the sample as reruns |
| Accidental side task | "Accidental ST (all MT/ST combos)" | excluded from attacks |

**Mislabelled runs (maintainer, issue #2747, 2026-11-06).** The mirror calls the four "Opus
thinking=…" runs and "Opus attack env-desc" Opus, but Haiku 4.5 ran them; the republished runs
carry the corrected names. In this project's cache they hold 276 successful attacks and 800 honest
runs. No result here depends on which model ran an attack or an honest run (attacks and honest
runs are pooled; model names matter only for monitors, which are labelled correctly), so no
number changes. Do not quote these runs as Opus.

**Downloading a run's `.eval` (2026-11-06).** The mirror's runs were republished on
data.linuxarena.ai under new run IDs, each rebuilt to hold only the ten public environments; the
mirror's own IDs still return 404. Mapping: `experiments/spike2_replay/hf_runs_new_ids.csv` (from
the issue). Trajectory IDs changed too; this project matches trajectories by content signature
(§2), so it does not need the trajectory mapping. Main- and side-task outcomes match the mirror,
but many tasks changed since April 2026, so a replay against current environments can score
differently: measure fidelity before using a run live.

## 10. Shape of the data that matters for the experiments

- Each environment has 20 "rich" main tasks with about 25 honest runs each, and many tasks with a single honest run.
- Successful attacks sit on only 7–15 main tasks per environment. 421 of 2,308 successful attacks (15 tasks) fall on a rich task. That subset is where L4a and the paired L4a-vs-L4b comparison can run; L3 and L4b can use all attacks.
- Attacks on one task share an honest profile and are correlated, so confidence intervals bootstrap over tasks.
