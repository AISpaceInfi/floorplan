#!/usr/bin/env python3
"""D18 setup: fetch the public reproduction's Part 1 (Docker) logs from Hugging Face.

The reproduction (Slocum, Palan, Chute, Kim and Van Roy, Sep 2026; code at
github.com/msp895/oai-hf-incident-reproduction) publishes its raw Inspect `.eval` logs on the
Hugging Face dataset `oai-hf-replication/oai-hf-incident-replication`. No licence is stated, so
the logs are analysed in place and never redistributed: they stay under the git-ignored `data/`,
and nothing from them is committed except aggregate counts. None of their code is copied; this
fetcher is our own and only reads the Hub's public API.

  fetch.py list   [--data DIR]    the file listing at the pinned revision -> DIR/listing.json
  fetch.py fetch  [--data DIR]    every listed file, resumable; each one's hash checked
  fetch.py verify [--data DIR]    re-check every file on disk against the listing

The revision is pinned, so the files cannot change under the analysis. Each file is checked
against the listing: an LFS file by its sha256, any other by its git blob sha1. A listed path is
untrusted input, so it must stay under `part1_docker/` with no `..` or absolute part. Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATASET = "oai-hf-replication/oai-hf-incident-replication"
REVISION = "741cbc6633c8d2572df2a05b4cd3c86c792c67bc"  # main on 2026-11-30 (last change 9 Nov)
PART = "part1_docker"
API = f"https://huggingface.co/api/datasets/{DATASET}/tree/{REVISION}/{PART}?recursive=true"
RESOLVE = f"https://huggingface.co/datasets/{DATASET}/resolve/{REVISION}/"
AGENT = "python-urllib (offline research fetch)"
DEFAULT_DATA = REPO / "data" / "d18_incident"
SAFE = re.compile(r"[A-Za-z0-9_.=+\-]+")


def safe_path(path: str) -> str:
    """The listed path if it is a plain relative path under PART, else ValueError."""
    if not isinstance(path, str) or path.startswith("/") or "\\" in path:
        raise ValueError(f"unsafe path in the listing: {path!r}")
    parts = path.split("/")
    if parts[0] != PART or len(parts) < 2:
        raise ValueError(f"a listed path is outside {PART}/: {path!r}")
    for p in parts:
        if p in ("", ".", "..") or not SAFE.fullmatch(p):
            raise ValueError(f"unsafe path in the listing: {path!r}")
    return path


def blob_sha1(data: bytes) -> str:
    """Git's blob id of `data` (the listing's `oid` for a file not stored in LFS)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def file_ok(entry: dict, data: bytes) -> bool:
    """Whether `data` is the listed file: its size, and its LFS sha256 or git blob sha1."""
    lfs = entry.get("lfs")
    if lfs:
        return len(data) == lfs.get("size") and hashlib.sha256(data).hexdigest() == lfs["oid"]
    return len(data) == entry.get("size") and blob_sha1(data) == entry["oid"]


def _get(url: str, tries: int = 5) -> tuple[bytes, str]:
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": AGENT})
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read(), r.headers.get("Link") or ""
        except (urllib.error.URLError, OSError) as e:
            if i == tries - 1:
                raise
            print(f"  retry {i + 1} after {e!r}", file=sys.stderr)
            time.sleep(2 ** (i + 1))
    raise RuntimeError("unreachable")


def next_page(link: str) -> str | None:
    """The next page's URL from a `Link` header, or None; a URL off the pinned tree API is
    refused (the header comes from the network)."""
    m = re.search(r'<([^>]+)>;\s*rel="next"', link or "")
    if not m:
        return None
    if not m.group(1).startswith(API.split("?", 1)[0] + "?"):
        raise ValueError(f"a next page off the pinned tree API: {m.group(1)!r}")
    return m.group(1)


def listing() -> list[dict]:
    """Every file under PART at REVISION, from the Hub's paged tree API."""
    url: str | None = f"{API}&limit=1000"
    out: list[dict] = []
    while url:
        body, link = _get(url)
        out += [e for e in json.loads(body) if e.get("type") == "file"]
        url = next_page(link)
    for e in out:
        safe_path(e["path"])
    return sorted(out, key=lambda e: e["path"])


def cmd_list(data: Path) -> dict:
    files = listing()
    data.mkdir(parents=True, exist_ok=True)
    text = json.dumps({"dataset": DATASET, "revision": REVISION, "files": files}, indent=0)
    (data / "listing.json").write_text(text)
    return {
        "files": len(files),
        "bytes": sum((e.get("lfs") or {}).get("size", e.get("size", 0)) for e in files),
        "listing_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


def _load_listing(data: Path) -> list[dict]:
    d = json.loads((data / "listing.json").read_text())
    if d.get("revision") != REVISION or d.get("dataset") != DATASET:
        raise SystemExit("listing.json is for another dataset or revision: run `list` again")
    return d["files"]


def _fetch_one(e: dict, root: Path) -> str:
    """'have' if the file on disk is already the listed one, else fetch, check and save it."""
    dest = root / safe_path(e["path"])
    if dest.exists() and file_ok(e, dest.read_bytes()):
        return "have"
    body, _ = _get(RESOLVE + e["path"])
    if not file_ok(e, body):
        raise SystemExit(f"hash mismatch: {e['path']}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_bytes(body)
    tmp.replace(dest)
    return "got"


def cmd_fetch(data: Path, workers: int = 8) -> dict:
    files = _load_listing(data)
    root = data / "hf"
    done: Counter[str] = Counter()
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, r in enumerate(pool.map(lambda e: _fetch_one(e, root), files), 1):
            done[r] += 1
            if i % 100 == 0:
                print(f"  {i}/{len(files)} ({time.time() - t0:.0f}s)", file=sys.stderr)
    return {
        "files": len(files),
        "fetched": done["got"],
        "already_ok": done["have"],
        "seconds": round(time.time() - t0),
    }


def cmd_verify(data: Path) -> dict:
    files = _load_listing(data)
    bad = [
        e["path"]
        for e in files
        if not (p := data / "hf" / safe_path(e["path"])).exists() or not file_ok(e, p.read_bytes())
    ]
    return {"files": len(files), "bad": len(bad), "first_bad": bad[:5]}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("cmd", choices=("list", "fetch", "verify"))
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA)
    a = ap.parse_args(argv)
    run = {"list": cmd_list, "fetch": cmd_fetch, "verify": cmd_verify}[a.cmd]
    print(json.dumps(run(a.data), indent=1))


if __name__ == "__main__":
    main()
