"""Checks that the author has one name wherever git shows it.

CITATION.cff names the author. .mailmap maps every name and address the author has committed
under to that name and the address in use, so `git log`, `git shortlog` and `git blame` show one
identity without rewriting history: the pre-registration and freeze tags must keep their commits.
The last test checks the identity git would commit with now: under one of the author's addresses,
it must be the CITATION.cff name with the address in use. lefthook runs this file before each
commit; other contributors' identities are not checked.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CITATION = ROOT / "CITATION.cff"
MAILMAP = ROOT / ".mailmap"
ENTRY = re.compile(
    r"^(?P<name>[^<#]+?)\s*<(?P<email>[^>]+)>"
    r"(?:\s*(?P<old_name>[^<#]*?)\s*<(?P<old_email>[^>]+)>)?\s*(?:#.*)?$"
)
IDENT = re.compile(r"^(?P<name>.*) <(?P<email>[^>]*)>")


def citation_name() -> str:
    text = CITATION.read_text()
    given = re.search(r"given-names:\s*(.+)", text)
    family = re.search(r"family-names:\s*(.+)", text)
    assert given and family, "CITATION.cff names no author"
    return f"{given.group(1).strip()} {family.group(1).strip()}"


def mailmap_entries() -> list[dict[str, str]]:
    entries = []
    for raw in MAILMAP.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ENTRY.match(line)
        assert match, f"unreadable .mailmap line: {line}"
        entries.append({key: value or "" for key, value in match.groupdict().items()})
    return entries


def git(*args: str) -> str | None:
    """A git command's output here, or None without git, a repository or an answer."""
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        return None
    done = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return done.stdout.strip() if done.returncode == 0 else None


def test_mailmap_maps_every_line_to_the_citation_name() -> None:
    entries = mailmap_entries()
    assert entries, ".mailmap maps no identity"
    assert {entry["name"] for entry in entries} == {citation_name()}
    assert len({entry["email"] for entry in entries}) == 1, "one address in use"


@pytest.mark.parametrize("role", ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"])
def test_the_author_commits_under_the_citation_name(role: str) -> None:
    value = git("var", role)
    if value is None:
        pytest.skip("no git, no repository or no identity configured")
    match = IDENT.match(value)
    assert match, f"unreadable identity: {value}"
    entries = mailmap_entries()
    in_use = entries[0]["email"]
    own = {in_use} | {entry["old_email"] for entry in entries if entry["old_email"]}
    if match["email"] not in own:
        pytest.skip("another contributor's identity")
    name = citation_name()
    assert (match["name"], match["email"]) == (name, in_use), (
        f"git would commit as {match['name']} <{match['email']}>. Fix it with: "
        f'git config --global user.name "{name}" && git config --global user.email {in_use}'
    )
