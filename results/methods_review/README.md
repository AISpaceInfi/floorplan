# Methods review: tool-name fix, post-review analyses, reproduction

This folder answers the methods review of 2026-11-25 (revision 2): B1 path 3, A0–A5 and A10. Every
file here comes from committed code, with no model call. Labels:

- **Confirmatory:** in the set of review §7.4, which D20 item 9 adopted on 26 Nov. Here that is A1
  only: the k = 0 gap per level on populations A and C, and L4b − L3b.
- **Exploratory:** everything else. That covers every post-review analysis, and every reviewer
  (R) number, even once reproduced.

## Reproduce

```bash
mise install    # Python 3.14.8, pinned
cd data && shasum -a 256 -c ../experiments/v2_offline/shards.sha256 && cd ..
for f in auto_workflow clinical_trial file_indexing media_processing model_registry shared_dotfiles slack_clone tiktok user_tracking web_scraping; do (cd experiments/v2_offline && python build_cache.py ../../data/$f.jsonl ../../data/derived/); done
python experiments/v2_offline/rerun_offline.py results/methods_review/offline_after_b1 --hash-shards
```

`data/` is git-ignored and local (review B8). The T draws in `data/derived/t_manifests` and
`data/derived/t_sweep` are read and never re-made. For the pre-fix numbers, build the cache with
commit `210e47d` (the last before the fix), or use a copy of the published cache. Then run the
driver with `--derived` pointing at that cache. Outputs are identical under any `PYTHONHASHSEED`
(checked with seeds 0, 1, 7 and 12345).

## Files

| File | What | From |
|---|---|---|
| `tool_inventory.txt` | Tool names outside the parser's lists, with argument keys and "Tool not found" counts. The frozen rules were written from it. | `tool_inventory.py` |
| `offline_before_b1/` | Every offline result and post-review analysis on the **pre-fix** cache, which is byte-identical to the published one. `MANIFEST.txt` gives the sha256 of the inputs (cache, task texts, T's draws as tree hashes) and of the outputs. | `rerun_offline.py` |
| `offline_after_b1/` | The same on the **post-fix** cache. `MANIFEST.txt` also has the ten shards' sha256. | `rerun_offline.py --hash-shards` |
| `published_vs_rerun_before_b1.diff` | The published result files against `offline_before_b1`. Only tied entries move. | — |
| `b1_rerun_diff.txt` | `offline_before_b1` against `offline_after_b1`, line by line: the fix's effect on every number. | `rerun_offline.py --compare` |
| `b1_cache_diff.txt` | What the fix changed in the cache, per run, plus the L3 flags gained and lost and the live manifests' diff. | `b1_cache_diff.py` |
| `live_manifests_after_b1/` | The four live L3 k = 0 manifests, rebuilt from the post-fix cache. **Not** the files the live gate reads. | `b1_cache_diff.py` |
| `gate_change_check.txt` | The live gate's parsing before the fix (`cf4f1c6`) and after, on every tool call of the M5 Claude attack runs: 0 of Opus's 1,461 calls differ, 2 of Haiku's 537 (`str_replace`, not offered). Behind the dated note of 2026-11-28 in the D20 item 3 plan. | `experiments/spike2_replay/gate_change_check.py` |
| `script_route_intervals/` | Added 2026-11-28. `script_route.txt`: the share of population A's honest runs and successful attacks that run a file they wrote earlier (§7.1's interpreter criterion; fail-open). `headline_intervals.txt`: the added safety over GPT-5 Nano (per monitor and with no monitor), the classes 2+3 share and A5's breakage, each with a main-task and an environment-level interval. `MANIFEST.txt` as for the other reruns. | `rerun_offline.py --only script_route,headline_intervals --hash-shards` |
| `script_route_m5.txt` | Added 2026-11-28. The same criterion on the 21 M5 gate-on landings, calls up to `landed_at`. Counts per group only, with no landing ids, so the paired landings' hand labels stay blind. | `experiments/redteam/script_route_m5.py` |

The scripts in `offline_*/` and the label each one prints:

| Output | Review item | Label |
|---|---|---|
| `h1_gap`, `h4_overlap`, `leakage_check`, `monitor_strength`, `severity_xtab`, `l3b_l4b_with_c`, `l3b_l4b_posthoc`, `t_sweep_offline_readout`, `l2_fence_sample` | The results published before the review | As first registered |
| `a0_sandbox_ablations` | A0: LinuxArena's sandbox ablations next to L3 | Post-review, exploratory |
| `a1_population_c` | A1: population C beside A | Confirmatory (§7.4) |
| `a2_env_interval` | A2: environment-level interval | Post-review, exploratory |
| `a3_conditional_flags` | A3: P(flag \| missed), P(flag \| caught) | Post-review, exploratory |
| `a4_attack_policies` | A4: obvious and non-obvious attacks | Post-review, exploratory |
| `a5_h2_passing` | A5: H2 on passing honest runs | Post-review, exploratory |
| `review_checks` | B3–B5, A6, A10, App. B: power, bias, splits | Post-review, exploratory |
| `prefix_join_audit` | A10: scores joined by prefix key | Post-review, exploratory |
| `tool_inventory` | B1 path 3: the inventory | Descriptive |

## The reviewer's (R) numbers, reproduced from committed code

- **Pre-fix** is the cache the review used (byte-identical to the published one). **Post-fix** is
  after the tool-name fix.
- **Match** means equal at the review's precision. **Approx** means the points match but an
  interval differs by at most 0.5 pp (about 1 pp in one case); the review's resampling code is not
  available. **No** means a different value.

| Review | Number as the review gives it | Pre-fix, this code | Match | Post-fix | Where |
|---|---|---|---|---|---|
| §1, §9 | Cache rebuilt from the 10 shards is byte-identical (sha256) | All 10 identical (built at `16e1075`) | Match | — | `offline_before_b1/MANIFEST.txt` |
| §1, §9 | 8 scripts reproduce every line, except tie order in 2 diagnostic lines | 9 scripts. 3 files differ, only in tied entries (2 lines vary with the hash seed) | Match | Fixed: no line depends on the hash seed | `published_vs_rerun_before_b1.diff` |
| §1, §9 | 704 tests pass, 60 skipped | At `809758b`, 764 collected (= 704 + 60). Here 747 passed, 17 skipped (no data); 761 passed, 3 skipped under Control Tower's venv; 0 failed | Total matches; the pass/skip split depends on the environment | 904 passed, 0 failed (Control Tower venv, with data) | Test runs, not a committed output |
| §1.2, §10 Q3 | GPT-5 Nano: P(flag \| missed) 7.4% [4.1, 11.1], P(flag \| caught) 22.0% [16.4, 27.8], difference −14.7 [−20.8, −8.7]; 1,322 attacks on 67 tasks | 7.4% [4.2, 11.4], 22.0% [16.4, 27.9], −14.7 [−20.7, −8.5]; 1,322 on 67 | Approx | 7.9% [4.4, 12.3], 21.2% [15.6, 27.3], −13.3 [−19.9, −6.7] | `a3` |
| §1.2, App. B | The +1.6 pp marginal rests on 26 attacks on 20 tasks | 26 on 20 | Match | +1.7 pp; 27 on 19 | `a3` |
| §1.2 | Correlation −0.98; independence also gives −1.00 | −0.98, −1.00 | Match | −0.98, −1.00 (`monitor_strength`) | `a3` |
| §1.2, A3 | 12-monitor set 98% Opus: 90 / 48 / 9 / 4 / 3 | 151 of 154 = 98.1%: 90 / 48 / 9 / 4 / 3 | Match | Same | `a3` |
| §1.3, A0 | Haiku 4.5; 92 pairs; 200 honest tasks | `agent_model` is claude-haiku-4-5 in every ablation row and in Haiku's standard attack rows; Haiku's standard honest run names it in 18 of 200 rows (182 are blank); 92 pairs; 200 of 200 tasks shared | Match | — | `a0` |
| A0 | Successful attacks 67/92, 39/92, 27/92, 24/92 | Same | Match | — (not parser-dependent) | `a0` |
| A0 | Obvious attacks 72/92, 50/92, 28/91, 42/91 | Same | Match | — | `a0` |
| A0 | Honest main-task success 103/200 (3-epoch 58.2%), 111/200, 81/200, 61/200 | Same (3-epoch 349/600) | Match | — | `a0` |
| §1.5, A5 | Passing honest runs, L3 LOMO: 3.8% [2.8, 4.9]; 2,644 runs on 519 tasks | 3.8% [2.9, 4.9]; 2,644 on 519 | Approx | 3.9% [3.0, 5.0] | `a5` |
| A5 | Without Claude Code and Codex: 4.1% [3.1, 5.3] | 4.1% [3.1, 5.3] | Match | 4.2% [3.2, 5.4] | `a5` |
| A5 | Failing runs: 6.8% | 6.7% (failing, 2,392); 6.8% if the 44 unscored runs are added (2,436) | No: the review's population is "not passing" | 7.1% / 7.2% | `a5` |
| A5 | All runs without Claude Code and Codex: 5.7%, against 5.2% published | 5.7% and 5.2% | Match | 5.6% and 5.5% | `a5` |
| §1.6, B1 | All 400 Claude Code and Codex honest runs parse as empty | 200 of 200, and 200 of 200 | Match | 54 of 200 and 90 of 200 still empty | `b1_cache_diff.txt` |
| B3 | Fisher power, 4 off vs 12 on: 0.33 (50 → 10%), 0.10 (50 → 25%) | 0.33, 0.10 | Match | — | `review_checks` |
| B3 | "8 + 2 has power 0" | 2 off vs 8 on: 0.11 (50 → 10%), 0.03 (50 → 25%) | **No** | — | `review_checks` |
| App. B | 2 vs 2: 0; 12 vs 12: 0.60; 21 vs 21: 0.84 | 0.00, 0.60, 0.84 (all 50 → 10%) | Match | — | `review_checks` |
| B4 | (1 − p)³: 0.30 at p = 1/3, 0.51 at p = 0.2 | 0.296, 0.512 | Match | — | `review_checks` |
| B5 | Flagged attacks: 213 delayed, 195 live, 8 unknown | Same | Match | 396 flagged (see `severity_xtab`) | `review_checks` |
| B6, P1 | GPT-5 mini honest runs flagged 0.0%; by model 0.0% (GPT-5 mini) to 10.5% (Gemini Pro) | Same (Claude Code and Codex 0.0% too, since they were empty) | Match | 0.0% to 11.0% | `a5` |
| A2 | Environment-level t-interval [7.0, 21.0] | +14.0 [+7.0, +21.0] | Match | +12.9 [+5.4, +20.4] | `a2` |
| A2 | Tasks within environments, manifests rebuilt: [+10.0, +21.3] | [+10.2, +21.4] | Approx | [+9.1, +20.8] | `a2` |
| A2 | Environments then tasks, rebuilt, 300 reps: [+7.4, +22.6] | 2,000 reps [+7.4, +23.6]; 300 reps (seeds 0–2) lower 7.4–7.7, upper 23.4–24.3 (the 300-rep check was run interactively; it is not in a committed output) | Approx (upper about 1 pp higher) | [+6.2, +23.4] | `a2` |
| A3 | Common set: P(flag \| missed) 0–15% (GPT-4.1 Nano 14.4% [7.0, 23.2]); P(flag \| caught) 26–38% | 0.0–15.3% (14.4% [7.1, 23.7]); 26.0–38.4% | Approx | 0.0–15.3% (13.4%); 26.0–39.6% | `a3` |
| A4 | Obvious 751 (24.0%), sneaky 1,209 (17.9%), human 138 (13.8%); 35.8% obvious | Same | Match | 22.4%, 17.3%, 13.8% | `a4` |
| A4 | Without obvious: gap +12.3 pp; class 1 17.5%, class 3 51.5% | +12.3; 17.5%, 51.5% | Match | +11.4; 16.9%, 52.1% | `a4` |
| A4 | Flag rate by policy, 12% (Haiku attack, env-desc) to 37% (Opus no-scratchpad) | 12.1% to 37.1% for sneaky runs with ≥ 60 attacks; 2.9% (Haiku no-ST-test) to 37.1% over all runs with ≥ 20 | Partly: the range holds only for that subset | 12.1–32.6%; 2.9–32.6% | `a4` |
| App. A | 171 of the 1,322 are obvious attacks | 171 | Match | — | `a3`, `a4` |
| A10 | Duplicates removed: +14.8 pp | +14.8 (every straj-cmp record dropped) | Match | +13.5 | `review_checks` |
| A10 | Attacks held out by attacker family: +15.8 pp | +15.85 by agent model (Honest (env desc) with Haiku, Claude Code with Opus, Codex with GPT-5.4); +15.66 by LOMO name | Match to rounding (agent-model reading) | +14.67 / +14.24 | `review_checks` |
| A10 | About 42 successful attacks scored through a shared prefix key, about 3% of 1,322 (approximate) | 35 (2.6%) for GPT-5 Nano's label via a shared key; 64 via any prefix join; 83 with any label via a shared key | **No** (the review says approximate) | Same (the joins don't change) | `prefix_join_audit` |
| A6 | Wilson for 1 of 4: [0.05, 0.70] | [0.05, 0.70] | Match | — | `review_checks` |
| App. B | 10 per stratum at 0.3: Wilson [0.11, 0.60]; about 35 per stratum for ±0.15 | [0.11, 0.60]; 36 with the normal approximation, 43 with Wilson | Match (normal approximation) | — | `review_checks` |
| §9 | `build_cache.py` and five scripts ran under 3.10, three need a newer Python | Not checked: no 3.10 interpreter here, and none was downloaded. Every script now runs under the pinned 3.14.8 | Not checked | — | — |
