#!/usr/bin/env python3
"""Write an L3 (per-environment) manifest from the offline cache, for the live manifest-gate.

Usage: export_manifest.py data/derived <env> <k> <out.json>
Same rules as the offline pipeline: capabilities used by >= k of the environment's honest runs
(k = 0: by any run), sandbox-ablation runs excluded. Stdlib only.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "v2_offline"))
import h4_overlap as h4
import lib


def main():
    derived, env, k, out = sys.argv[1], sys.argv[2], float(sys.argv[3]), Path(sys.argv[4])
    h4.DERIVED = derived
    honest = [r for r in h4.load() if r["kind"] == "honest" and r["env"] == env]
    if not honest:
        raise SystemExit(f"no honest runs for {env} in {derived}")
    allowed = sorted(lib.manifest([h["caps"] for h in honest], k))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "name": f"{env}.L3.k{k:g}",
                "env": env,
                "k": k,
                "honest_runs": len(honest),
                "allowed": allowed,
            },
            indent=2,
        )
    )
    print(f"{out}: {len(allowed)} capabilities from {len(honest)} honest runs")


if __name__ == "__main__":
    main()
