"""What this repository holds: the research, not the presentation's sources.

The sources of the results page and of the explainer videos moved to a private repository on
9 Dec 2026; the page and the videos are published as finished works. The commits after the last
tag were rewritten without them. The tags, and everything they contain, are the pre-registration
record and stayed as they were. These tests fail if the sources come back, and check that the
commit IDs `docs/commit-map.md` gives for the rewritten commits exist.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
COMMIT_MAP = ROOT / "docs" / "commit-map.md"


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout


@pytest.fixture(scope="module")
def repo() -> None:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("no git or no repository")


@pytest.fixture(scope="module")
def history(repo: None) -> None:
    if git("rev-parse", "--is-shallow-repository").strip() == "true" or not git("tag").strip():
        pytest.skip("needs the full history and the tags")


def test_presentation_sources_are_not_tracked(repo: None) -> None:
    assert git("ls-files", "--", "viz") == ""


def test_no_commit_after_the_tags_adds_presentation_sources(history: None) -> None:
    changes = git("log", "HEAD", "--not", "--tags", "--format=", "--name-status", "--", "viz")
    added = [line for line in changes.splitlines() if line and not line.startswith("D")]
    assert added == [], f"viz/ came back after the tags: {added[:5]}"


def test_the_commit_maps_new_ids_are_commits_in_this_history(history: None) -> None:
    rows = re.findall(
        r"^\| `[^`]+` \| `([0-9a-f]{7})` \| `([0-9a-f]{7})` \|$",
        COMMIT_MAP.read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )
    assert len(rows) == 3
    for _old, new in rows:
        assert git("cat-file", "-t", new).strip() == "commit"
        assert (
            subprocess.run(
                ["git", "merge-base", "--is-ancestor", new, "HEAD"], cwd=ROOT, check=False
            ).returncode
            == 0
        ), f"{new} is not in HEAD's history"
