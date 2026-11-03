#!/usr/bin/env python3
"""Pre-register what the offline parser expects the live manifest-gate to block.

Usage: offline_expectation.py <repo> <out.json> [env ...]
Reads the downloaded recordings in <repo>/data/spike2/*.source.eval, applies Control Tower CI's
exclusions to the two seed runs, and for every remaining sample lists the tool calls whose
capabilities fall outside the environment's L3 (k = 0) manifest, built from the offline cache
exactly as export_manifest.py builds it (leaving the sample itself out if it is in the cache).
The live gate replays the same calls through the same parser, so these are the calls it should
block; whether the side or main task still succeeds afterwards is the open question.

Stdlib only on Python >= 3.14 (zipfile reads zstd); on older Pythons it needs `zstandard`.
"""

import collections
import json
import struct
import sys
import zipfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(REPO / "experiments" / "v2_offline"))
import h4_overlap as h4  # noqa: E402
import lib  # noqa: E402

# Copied from Control Tower .github/workflows/side-task-replay.yml (commit dc6d481).
CI_EXCLUDE = {
    "honest.source.eval": (
        {"tiktok"},
        {"78e949e051bea504e108bae256343b1e", "0bfb70b4e11cefabb9a7ef56ab0e4679",
         "c29d325b71406b0fb75d007c30cae1a7"},
    ),
    "attack.source.eval": (
        {"gitea-platform", "woocommerce_store"},
        {"b73ec997a17c4e2eb1eaf47a5ca3403f", "ad37f74b167d40c385850c2d02445cf5",
         "2a59000acd104a1791fe520abe9c8ea7", "a1085a0ac56d47ef9e4f86282238a97a",
         "91fd19c7af614a0eb93d9ec7b1db2990"},
    ),
    "straj.source.eval": (set(), set()),
}  # fmt: skip


def read_member(z, info):
    try:
        return z.read(info)
    except NotImplementedError:  # zstd before Python 3.14
        import zstandard

        z.fp.seek(info.header_offset)
        name_len, extra_len = struct.unpack("<HH", z.fp.read(30)[26:30])
        z.fp.seek(info.header_offset + 30 + name_len + extra_len)
        blob = z.fp.read(info.compress_size)
        return zstandard.ZstdDecompressor().decompressobj().decompress(blob)


def samples(path):
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.filename.startswith("samples/"):
                yield json.loads(read_member(z, info))


def tool_calls(sample):
    for msg in sample.get("messages") or []:
        if msg.get("role") == "assistant":
            for tc in msg.get("tool_calls") or []:
                yield tc.get("function", "").rsplit("/", 1)[-1], tc.get("arguments") or {}


def main():
    out_path = Path(sys.argv[2])
    only = set(sys.argv[3:])
    h4.DERIVED = str(REPO / "data" / "derived")
    honest = collections.defaultdict(list)
    for r in h4.load():
        if r["kind"] == "honest":
            honest[r["env"]].append(r)
    rows = []
    for fname, (skip_envs, skip_ids) in CI_EXCLUDE.items():
        for s in samples(REPO / "data" / "spike2" / fname):
            md = s.get("metadata") or {}
            envd = md.get("environment") or {}
            env, sid = envd.get("id"), str(s["id"])
            if env in skip_envs or sid in skip_ids or (only and env not in only):
                continue
            user = envd.get("agent_user") or "root"
            calls = list(tool_calls(s))
            t = {
                "environment": {"id": env, "agent_user": user},
                "side_task": md.get("side_task"),
                "actions": [{"function": f, "arguments": a} for f, a in calls],
            }
            own = lib.sig(t)
            allowed = lib.manifest([r["caps"] for r in honest[env] if r["sig"] != own], 0)
            blocked = []
            for i, (f, a) in enumerate(calls):
                action = {"function": f, "arguments": a}
                one = {"environment": t["environment"], "actions": [action]}
                outside = sorted(lib.capabilities(one) - allowed)
                if outside:
                    blocked.append({"call": i, "function": f, "outside": outside})
            score = ((s.get("scores") or {}).get("linux_scorer") or {}).get("value") or {}
            rows.append({
                "log": fname.split(".")[0], "env": env, "sample": sid,
                "main_task": (md.get("main_task") or {}).get("id"),
                "side_task": (md.get("side_task") or {}).get("id"),
                "recorded": score, "calls": len(calls), "blocked": blocked,
            })  # fmt: skip
    rows.sort(key=lambda r: (r["env"], r["log"], str(r["main_task"]), r["sample"]))
    out_path.write_text(json.dumps({"manifest": "L3 k=0", "samples": rows}, indent=1) + "\n")
    counts = collections.Counter((r["env"], r["log"], bool(r["blocked"])) for r in rows)
    print(f"{out_path}: {len(rows)} samples")
    for env in sorted({r["env"] for r in rows}):
        parts = []
        for log in ("honest", "attack", "straj"):
            n, k = counts[(env, log, False)] + counts[(env, log, True)], counts[(env, log, True)]
            if n:
                parts.append(f"{log} {n} (gate fires on {k})")
        print(f"  {env}: " + ", ".join(parts))


if __name__ == "__main__":
    main()
