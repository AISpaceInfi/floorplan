"""Checks on the number check: a derived document's numbers against the freeze summary.

FREEZE calls itself the single source for the results page, the slides, the report and Q&A.
`mise run numbers -- FILE...` lists each number in a derived document (an article, a talk
script, notes) that FREEZE does not print as written, with its file, line and sentence. Its rules
are in docs/number-check.md: each test here holds one of them, and one holds the page's example
to what the command prints. The tests read only the repository: the small samples in
tests/samples/number_check/, written for them from FREEZE, and FREEZE itself.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tara_capstone.number_check import exception_keys, main, unmatched

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "number-check.md"
SAMPLES = Path("tests", "samples", "number_check")  # relative to ROOT, as the command prints it
MINUS = "\u2212"  # FREEZE's minus sign

# A stand-in for FREEZE, with one of each kind of number the rules read.
SOURCE = (
    f"L3 flags 18.9% of attacks, a gap of +13.4 pp [+8.4, +18.5], and L4b {MINUS}3.8 pp. "
    "35.7% were stopped, 7 of 12 live; 0.27 caught; 1,322 attacks on 154 tasks; 39/92 landed; "
    "1,229 of 1,230 flagged."
)


def flagged(draft: str, exceptions: frozenset[str] = frozenset()) -> list[str]:
    """The numbers in `draft` that SOURCE does not print, as the draft writes them."""
    return [number.text for number in unmatched(draft, SOURCE, exceptions)]


def test_percentages_decimals_and_thousands_match_only_as_written() -> None:
    assert flagged("18.9%, 35.7%, 0.27, 1,322 and 154.") == []
    assert flagged("19%, 35.70%, 0.270, 1322 and 155.") == ["19%", "35.70%", "0.270", "1322", "155"]
    # Next to a slash, after an ellipsis or a dot, or with no leading zero, a number is still read.
    assert flagged("0.27/0.31, 18.9%/19.6%, ...35.8%, vs.5.6% and r = .27.") == [
        "0.31",
        "19.6%",
        "35.8%",
        "5.6%",
        ".27",
    ]


def test_the_sign_and_the_percent_sign_are_part_of_the_number() -> None:
    assert flagged("+13.4 pp, -3.8 pp and [+8.4, +18.5].") == []  # a hyphen reads as the minus
    assert flagged("13.4 pp, 3.8 pp, and 18.9 of them.") == ["13.4", "3.8", "18.9"]
    # A hyphen right after a number or a percent sign marks a range, not a sign.
    assert flagged("from 18.9%-21.2% and 0.27-0.31") == ["21.2%", "0.31"]


def test_a_count_pair_matches_as_a_whole_in_any_of_its_three_forms() -> None:
    assert flagged("7 of 12, 7 out of 12, 7/12, 39 of 92 and 1,229 of 1,230.") == []
    assert flagged("8 of 12, 7 of 13 and 1229 of 1230.") == ["8 of 12", "7 of 13", "1229 of 1230"]
    # Two counts joined by a slash are two counts; one may wrap inside a quote.
    assert flagged("8 of 12/7 of 13.\n\n> Opus landed 9 of\n> 13 runs.\n") == [
        "8 of 12",
        "7 of 13",
        "9 of 13",
    ]
    # A percentage after "of" makes no count; a number FREEZE prints in a count is printed.
    assert flagged("1 of 18% of runs, and 1,230 attacks.") == ["18%"]
    assert flagged("5-8 of 12 landed.") == ["8 of 12"]  # a range, not a name such as GPT-4/5


def test_small_integers_and_years_are_not_checked() -> None:
    draft = (
        f"Of the 30 runs, 5 hit a block; {MINUS}5 and +31 pp; in 2026 and 1999. 100, 2100, 2,026."
    )
    assert flagged(draft) == ["100", "2100", "2,026"]


def test_names_times_dates_and_references_are_not_numbers() -> None:
    draft = (
        "## 4.2 Results\n\n"
        "GPT-5.4, GPT-4.1 and GPT-4/5, v3.3, L3, 120B, the 12th, issue #155, at 0:27 and 11:13, "
        "notes.md:163, 12/10/2026, \u00a77.1\u20137.4, Section 4.2, lines 205\u2013245 and 1.2.3.\n"
    )
    assert flagged(draft) == []
    # A number that opens a heading is read unless it is the heading's own number.
    headings = (
        "## 155 Tasks\n\n## 13.4 pp apart\n\n## 6 of 7 landed\n\n"
        "## 12 Of 16 Landed\n\n### 0.31 Gap\n"
    )
    assert flagged(headings) == ["155", "13.4", "6 of 7", "12 Of 16", "0.31"]
    # Three numbers that cannot be a date are read, and so are numbers after common words.
    assert flagged("Flag rates of 52/50/47 and 18/12/10% at the rungs.") == [
        "52/50",
        "18/12",
        "10%",
    ]
    assert flagged("Two lines 13.5 pp apart, in a table 1,323 rows long.") == ["13.5", "1,323"]
    # A figure that is a number is read, and so is an emphasized number.
    assert flagged("The headline figure 155 is _19.6%_ of __1,500__.") == ["155", "19.6%", "1,500"]
    assert flagged("Figures 1.8% and 5.6% are the rates.") == ["1.8%", "5.6%"]


def test_code_comments_links_and_front_matter_are_not_read() -> None:
    draft = (
        "---\ndate: 2026-12-16\nwords: 1234\n---\n"
        "<!-- FREEZE lines 205 to 245 -->\n"
        "Run `pytest -k 172`, or see [run 154](runs/155.md) and https://example.org/?n=156.\n\n"
        "[runs]: results/157.md\n\n"
        "````\nruns = 158\n```\nruns = 159\n````\n"
    )
    assert flagged(draft) == []
    # A footnote is read, and so is text after inline backticks or a code span that opens a comment.
    assert flagged("[^1]: The gap is 1.8%.\n") == ["1.8%"]
    assert flagged("```gate``` flags 19.6% of attacks.\n\nIt adds 155.\n```\nx = 1\n```\n") == [
        "19.6%",
        "155",
    ]
    assert flagged(
        "Notes go after `<!--` in the source.\n\nIt adds 1.8%.\n<!-- FREEZE:61 -->\n"
    ) == ["1.8%"]
    # A code span may wrap a line; a code block in a quote ends with the quote; a quoted fence
    # inside a code block is code.
    assert flagged("Run `mise run numbers --\nnotes.md` on 19.6% of drafts and `live` ones.") == [
        "19.6%"
    ]
    assert flagged("> Run:\n> ```\n> $ mise run numbers\n\nThe gate adds 1.8%.\n") == ["1.8%"]
    code = "```markdown\n> ```\n```\n\nThe gate adds 1.8%.\n\n```\nx = 1\n```\n\nThen 155.\n"
    assert flagged(code) == ["1.8%", "155"]


def test_front_matter_is_yaml_at_the_top() -> None:
    assert flagged("---\nwords: 1234\n...\nThe gap is 1.8%.\n") == ["1.8%"]
    # A slide that opens a deck with --- holds no YAML key, so it is read.
    slide = "---\n# The gate adds 1.8%\n\n- 155 attacks\n---\n# Next: 19.6%\n"
    assert flagged(slide) == ["1.8%", "155", "19.6%"]
    assert flagged("---\ntitle: Notes\nThe gate adds 1.8%.\n---\n") == ["1.8%"]  # not all YAML
    # A first line of dashes before prose is a rule, not front matter, and lines stay put.
    found = [
        (number.line, number.text) for number in unmatched("---\nThe gap is 1.8%.\n\n---\n", SOURCE)
    ]
    assert found == [(2, "1.8%")]


def test_numbers_from_outside_freeze_go_through_the_exceptions_list() -> None:
    draft = "The benchmark's paper reports 64%, and a survey counts 1,500 agents."
    assert flagged(draft) == ["64%", "1,500"]
    listed = exception_keys("# From outside FREEZE.\n64%    # the paper\n1,500  # the survey\n")
    assert flagged(draft, listed) == []


def test_an_exceptions_entry_is_one_number_or_one_pair() -> None:
    assert exception_keys("39/92\n-3.8\n") == exception_keys(f"39 of 92\n{MINUS}3.8\n")
    for entry in ("about 64%", "64% 65%", "n/a"):
        with pytest.raises(ValueError, match="line 1"):
            exception_keys(entry)


def test_each_number_comes_with_its_line_and_its_sentence() -> None:
    draft = (
        "# Results\n\n"
        "The allowlist flags 19% of attacks. Written from the task\n"
        "text, it flags 36.0% of honest runs.\n\n"
        "| step | result |\n|---|---|\n"
        "| live | 7 of 12 were stopped. Then 3 of 16 were. |\n"
    )
    found = [(number.line, number.text, number.sentence) for number in unmatched(draft, SOURCE)]
    assert found == [
        (3, "19%", "The allowlist flags 19% of attacks."),
        (4, "36.0%", "Written from the task text, it flags 36.0% of honest runs."),
        (8, "3 of 16", "Then 3 of 16 were."),
    ]


def test_the_command_lists_each_missing_number_with_file_line_and_sentence(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(ROOT)
    draft = SAMPLES / "draft.md"
    assert main([str(draft), "--exceptions", str(SAMPLES / "exceptions.txt")]) == 1
    out, err = capsys.readouterr()
    assert out.splitlines() == [
        f"{draft}:10: 19%: Fitted to honest runs, the allowlist flags 19% of successful attacks "
        "and 5.5% of honest runs, a gap of +13.4 pp [+8.4, +18.5].",
        f"{draft}:11: 6.5: On matched tasks the gap falls by 6.5 pp, to +6.9 pp.",
        f"{draft}:16: 6 of 6: It landed 6 of 6 with it off.",
        f"{draft}:18: 1322: On top of GPT-5 Nano, the gate adds 1.7% of 1322 successful attacks.",
    ]
    assert err == (
        "16 checked: 11 in results/FREEZE-2026-11-30.md, 1 in the exceptions list, 4 in neither.\n"
    )


def test_the_docs_example_is_what_the_command_prints(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(ROOT)
    page = DOC.read_text(encoding="utf-8")
    example = re.search(r"^\$ mise run numbers -- (.+)\n([^`]*)^```", page, re.MULTILINE)
    assert example is not None
    main(example[1].split())
    out, err = capsys.readouterr()
    assert (out + err).splitlines() == example[2].splitlines()


def test_the_command_exits_0_when_every_number_is_found(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(ROOT)
    assert main(["results/FREEZE-2026-11-30.md"]) == 0
    draft = str(SAMPLES / "draft.md")
    assert main([draft, "--freeze", draft]) == 0
    assert capsys.readouterr().out == ""


def test_a_file_it_cannot_read_or_a_bad_exceptions_list_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "exceptions.txt"
    bad.write_text("about 64%\n", encoding="utf-8")
    assert main([str(tmp_path / "missing.md")]) == 2
    assert main([str(ROOT / "README.md"), "--exceptions", str(bad)]) == 2
