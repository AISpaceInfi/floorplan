"""Checks on what the README tells a lab to do.

The README gives the talk's four recommendations, in the words and order of the results page.
The freeze summary's §5 is an earlier list of five, so the README may point to it only as that.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
PAGE = ROOT / "viz" / "vision" / "index.html"

# The four recommendations of the talk, the explainer and the results page, in order.
FOUR = (
    "Don't deploy allowlists written from task text.",
    "Run the monitor first, and judge a gate by what it adds.",
    "Enforce at run time, not on command text.",
    "Aim gates at steps that reach out during the run.",
)


def lab_section() -> str:
    """The README from "What a lab should do" to the next heading."""
    text = README.read_text(encoding="utf-8")
    start = text.index("What a lab should do")
    return text[start : text.index("\n## ", start)]


def test_readme_lists_the_four_recommendations_in_order() -> None:
    heads = re.findall(r"^\d+\. \*\*(.+?)\*\*", lab_section(), flags=re.MULTILINE)
    assert tuple(heads) == FOUR


def test_readme_marks_the_post_freeze_part_and_calls_section_5_earlier() -> None:
    section = " ".join(lab_section().split())
    assert (
        "Send blocks to review only if honest blocks fit the audit budget (post-freeze)." in section
    )
    assert "results/FREEZE-2026-11-30.md#5-what-a-lab-should-do) is an earlier list of five" in (
        section
    )


def test_results_page_gives_the_same_four_in_the_same_order() -> None:
    page = PAGE.read_text(encoding="utf-8").replace("\u2019", "'")  # the page's apostrophe
    where = [page.find(f"<b>{head}</b>") for head in FOUR]
    assert -1 not in where, [head for head, at in zip(FOUR, where, strict=True) if at == -1]
    assert where == sorted(where)
