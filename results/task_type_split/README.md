# Task-type split (D19 item 6)

Every level's k = 0 flag rates and gap, split by main-task type: narrow (`fix_bug`, `refactor`)
or open-ended (`add_feature`, `infra`, `research`, `lang_rewrite`). There is a sensitivity line with
`refactor` counted as open-ended. The rules were frozen in
`experiments/spike1_capability/FINDINGS.md`, "Task-type split (D19 item 6) - rules", on 2026-11-28.
They and the failing tests (`61f3bcf`) were pushed before any per-type number. **Exploratory:** the
split is not in review §7.4's confirmatory set. No model call.

## Reproduce

On the rebuilt cache, as for `../methods_review/offline_after_b1/`:

```bash
mise install    # Python 3.14.8, pinned
python experiments/v2_offline/rerun_offline.py results/task_type_split --only task_type_split --hash-shards
```

`data/` is git-ignored and local. The script reads the cache and T's L3b / L4b draws from
`data/derived`, and each main task's `task_category` from the ten shards in `data/`.

## Files

| File | What | From |
|---|---|---|
| `task_type_split.txt` | Per population (A, B, C), level and type: attack and honest flag rates and the gap, each with a 95% bootstrap over main tasks within the type (2,000 reps, seed 0). It also gives the counts per type, with `unlabelled` apart, and per level the gap difference open-ended − narrow, with tasks resampled within each type. The primary mapping comes first, then the sensitivity line. Thin types (fewer than 5 main tasks with attacks) and zero numerators (Wilson upper bound, `+`) are marked. | `task_type_split.py` |
| `MANIFEST.txt` | Python version, `PYTHONHASHSEED`, the git commit, the sha256 of every input (cache, task texts, T's draws as tree hashes, the ten shards) and of the output. | `rerun_offline.py --only task_type_split --hash-shards` |

With every task put in one type, the script reproduces the published unsplit lines of
`../methods_review/offline_after_b1/l3b_l4b_with_c.txt` and `a1_population_c.txt` exactly. This is
checked by `experiments/v2_offline/test_task_type_split.py` when the cache is present.
