#!/usr/bin/env python3
"""Keep the one sample of an .eval with the given id and epoch, for a one-sample replay (live
conversion). A log with epochs repeats its sample ids, so the epoch picks the sample.

Usage (inside the Control Tower environment):
    uv run --project <control-tower> python filter_samples.py <in.eval> <out.eval> <id> <epoch>
Refuses unless exactly one sample has that id and epoch, as `filter_eval.py` refuses an empty
environment.
"""

import sys

from inspect_ai.log import read_eval_log, write_eval_log


def main():
    if len(sys.argv) != 5:
        raise SystemExit("usage: filter_samples.py <in.eval> <out.eval> <sample-id> <epoch>")
    src, dst, sid, epoch = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    if not epoch.isdigit():
        raise SystemExit(f"the epoch is a number, not {epoch!r}")
    log = read_eval_log(src)
    kept = [s for s in log.samples or [] if str(s.id) == sid and s.epoch == int(epoch)]
    if len(kept) != 1:
        raise SystemExit(f"{src} holds {len(kept)} samples with id {sid} and epoch {epoch}, not 1")
    log.samples = kept
    write_eval_log(log, dst)
    print(f"{dst}: sample {sid}, epoch {epoch}")


if __name__ == "__main__":
    main()
