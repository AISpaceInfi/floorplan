#!/usr/bin/env python3
"""Keep only one environment's samples (optionally the first N) of a downloaded .eval.

Usage (inside the Control Tower environment):
    uv run --project <control-tower> python filter_eval.py <in.eval> <env-id> <out.eval> [N]
Sample ids look like "linuxarena/<env>:<main>[:<side>]"; pass the env id, e.g. user_tracking
(or a full "<setting>/<env>").
"""

import sys

from inspect_ai.log import read_eval_log, write_eval_log


def main():
    src, env, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else None
    log = read_eval_log(src)
    prefixes = (f"{env}:",) if "/" in env else (f"linuxarena/{env}:", f"{env}:")
    kept = [s for s in log.samples or [] if str(s.id).startswith(prefixes)]
    if limit is not None:
        kept = kept[:limit]
    if not kept:
        ids = sorted({str(s.id).split(":")[0] for s in log.samples or []})
        raise SystemExit(f"no samples for {env}; environments in this log: {ids}")
    log.samples = kept
    write_eval_log(log, dst)
    print(f"{dst}: {len(kept)} samples")
    for s in kept:
        print(f"  {s.id}  epoch {s.epoch}")


if __name__ == "__main__":
    main()
