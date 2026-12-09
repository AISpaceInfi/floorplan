"""Shared test setup for the whole repository.

A git hook exports variables such as GIT_DIR: `git push` from a linked worktree gives the pre-push
hook GIT_DIR, and the hook runs the tests. A test that makes a repository in tmp_path would then run
its `git init` and `git commit` in this repository instead (on 9 Dec 2026 that set core.bare in its
config). So the variables that point git at another repository are cleared before any test module
is imported. Tests that read this repository run git in it through cwd, which needs none of them.
"""

from __future__ import annotations

import os

for name in (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
):
    os.environ.pop(name, None)
