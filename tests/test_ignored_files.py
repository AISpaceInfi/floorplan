"""Files that must never be committed: environment files and the link to the private notes.

`.env` files hold API keys; `.env.example` documents them and is tracked. `_context` is a link to
the owner's private project notes (AGENTS.md). A global ignore file may keep both out on one
machine, but a clone anywhere else, such as a cloud session, has only this repository's
`.gitignore`. So the tests ask git what `git add -A` stages when `.gitignore` is the only ignore
source.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NEVER_STAGED = {".env", ".env.local", "experiments/.env", "_context"}

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def staged_by_add_all(tmp_path: Path) -> set[str]:
    """Return what `git add -A` stages in a new repository whose only ignore file is ours."""
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "README.md").write_text("private\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    # Turn off the other ignore sources: the global ignore file and info/exclude.
    no_excludes = tmp_path / "no-excludes"
    no_excludes.write_text("", encoding="utf-8")
    subprocess.run(["git", "config", "core.excludesFile", str(no_excludes)], cwd=repo, check=True)
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "exclude").write_text("", encoding="utf-8")
    shutil.copyfile(ROOT / ".gitignore", repo / ".gitignore")
    for name in (".env", ".env.local", "experiments/.env", ".env.example"):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("EXAMPLE=1\n", encoding="utf-8")
    # A symlink, as in the owner's checkout: git treats it as a file, so `_context/` would miss it.
    (repo / "_context").symlink_to(notes, target_is_directory=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    listed = subprocess.run(
        ["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout
    return set(listed.splitlines())


def test_env_files_and_the_notes_link_are_never_staged(tmp_path: Path) -> None:
    assert staged_by_add_all(tmp_path) & NEVER_STAGED == set()


def test_the_documented_env_example_is_still_staged(tmp_path: Path) -> None:
    assert {".env.example", ".gitignore"} <= staged_by_add_all(tmp_path)
