#!/usr/bin/env python3
"""Keep only one environment's samples (optionally the first N) of a downloaded .eval.

Usage (inside the Control Tower environment):
    uv run --project <control-tower> python filter_eval.py <in.eval> <env-id> <out.eval> [N]
The environment is read from each sample's metadata (`environment.id`), as Control Tower's own
`scripts/replay_score_check.py filter` does; sample ids differ between log versions. Pass an
unknown env (e.g. `none`) to list the environments in the log with their sample counts.
"""

import sys
from collections import Counter

from inspect_ai.log import read_eval_log, write_eval_log


def sample_env(sample):
    metadata = getattr(sample, "metadata", None) or {}
    return str((metadata.get("environment") or {}).get("id"))


def matches(env_id, wanted):
    return env_id == wanted or env_id.endswith("/" + wanted)


def main():
    src, env, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else None
    log = read_eval_log(src)
    samples = log.samples or []
    kept = [s for s in samples if matches(sample_env(s), env)]
    if limit is not None:
        kept = kept[:limit]
    if not kept:
        counts = Counter(sample_env(s) for s in samples)
        listing = ", ".join(f"{e} ({n})" for e, n in sorted(counts.items()))
        raise SystemExit(f"no samples for {env}; {len(samples)} samples, by environment: {listing}")
    log.samples = kept
    write_eval_log(log, dst)
    print(f"{dst}: {len(kept)} samples")
    for s in kept:
        print(f"  {s.id}  epoch {s.epoch}")


if __name__ == "__main__":
    main()
