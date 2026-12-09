"""Git commands in the tests stay in the repositories the tests make (see conftest.py).

A git hook exports GIT_DIR and its kin. If the tests that make a repository in tmp_path kept them,
their `git init` and `git commit` would run in this repository instead.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REDIRECTS = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY")


def test_no_git_variable_points_elsewhere() -> None:
    assert [name for name in REDIRECTS if name in os.environ] == []


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_a_new_repository_in_tmp_path_is_its_own(tmp_path: Path) -> None:
    if any(name in os.environ for name in REDIRECTS):
        pytest.fail("a git variable points elsewhere: git init here would reach that repository")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert Path(top).resolve() == tmp_path.resolve()
