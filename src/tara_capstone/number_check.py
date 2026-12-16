"""List the numbers in a derived document that the freeze summary does not print.

``mise run numbers -- FILE [FILE ...] [--exceptions LIST]`` prints, for each number in FILE that
``results/FREEZE-2026-11-30.md`` does not print as written, the file, the line, the number and the
sentence it is in. The rules are in ``docs/number-check.md``.
"""

from __future__ import annotations

import argparse
import bisect
import itertools
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FREEZE = ROOT / "results" / "FREEZE-2026-11-30.md"

MINUS = "\u2212"  # FREEZE writes a negative number with the minus sign, not a hyphen
SIGNS = ("+", "-", MINUS)

INTEGER = r"[0-9]{1,3}(?:,[0-9]{3})+(?![0-9])|[0-9]+"
SINGLE = re.compile(
    rf"(?P<sign>[+\-\u2212]?)(?P<digits>(?:{INTEGER})(?:\.[0-9]+)?|(?<![.A-Za-z0-9])\.[0-9]+)(?P<percent>%?)"
)
PAIR = re.compile(rf"(?P<n>{INTEGER})(?:(?i:\s+(?:out\s+)?of\s+)|/)(?P<m>{INTEGER})")
JOINED = re.compile(r"[.:][0-9]")  # the rest of 1.2.3 or 11:13

# Text that is not read: quote marks, front matter and code blocks (found line by line), then these.
QUOTE = re.compile(r"[ \t]*(?:>[ \t]?)+")  # blanked, so that a count can wrap inside a quote
YAML_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*:(?:[ \t]|$)")
YAML_LINE = re.compile(rf"{YAML_KEY.pattern}|[ \t]|-[ \t]|#|$")
FENCE = re.compile(r"[ ]{0,3}(`{3,}(?=[^`]*$)|~{3,})")
COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
COMMENT_OR_CODE = re.compile(
    r"<!--[\s\S]*?-->|(?<!`)(`+)(?!`)(?:[^\n]|\n(?![ \t]*\n))+?(?<!`)\1(?!`)"
)
LINK_DEFINITION = re.compile(r"^[ ]{0,3}\[(?!\^)[^\]\n]+\]:[ \t]*\S.*$", re.MULTILINE)
LINK_TARGET = re.compile(r"\]\([^()\s]*(?:\s+\"[^\"\n]*\")?\)")
URL = re.compile(r"https?://[^\s<>()\[\]`\"']+")

# Digits that are not numbers: a heading's own number (## 4.2 Results, ## 7. Deviations, but not
# ## 155 tasks or ## 12 Of 16 Landed), dates, and references to a part of a text.
SECTION_NUMBER = re.compile(
    r"^([ ]{0,3}#{1,6}[ \t]+)([1-9][0-9]?(?:\.[0-9]{1,2})*\.?)"
    r"(?![ \t]+(?i:(?:out[ \t]+)?of)\b)(?=[ \t]+[^a-z\s]|[ \t]*$)",
    re.MULTILINE,
)
DAY, MONTH = r"(?:0?[1-9]|[12][0-9]|3[01])", r"(?:0?[1-9]|1[0-2])"
DATE = re.compile(
    rf"(?<![0-9/])(?:(?:{DAY}/{MONTH}|{MONTH}/{DAY})/(?:[0-9]{{4}}|[0-9]{{2}})"
    rf"|[0-9]{{4}}/{MONTH}/{DAY})(?![0-9/%])"
)
PART = r"[0-9]+(?:\.[0-9]+)*"  # a section, table or figure number: 4, 4.2, 7.1.3
REFERENCE = re.compile(
    rf"(?:(?:\u00a7+[ \t]*|\b(?i:sections?|tables?)[ \t]+|\b(?:Figures?|Fig\.)[ \t]+)"
    rf"{PART}(?:[-\u2013]{PART})?|\b(?i:lines?)[ \t]+[0-9]+(?:[-\u2013][0-9]+)?)"
    r"(?![0-9%]|[.,][0-9])"
)

# The blocks a sentence is looked for in, and where a sentence ends.
TABLE_ROW = re.compile(r"[ \t]*\|")
HEADING = re.compile(r"[ ]{0,3}#{1,6}(?:[ \t]|$)")
LIST_ITEM = re.compile(r"[ \t]*(?:[-*+]|[0-9]+[.)])[ \t]")
PIPE = re.compile(r"(?<!\\)\|")
DIVIDER = re.compile(r"[ \t]*:?-+:?[ \t]*")
SENTENCE_END = re.compile(
    r"[.!?][\"'\u2019\u201d)\]*_]*(?=\s+[^\sa-z])"
    r"|[\u3002\uff01\uff1f][\"'\u2019\u201d\u300d\u300f\uff09)\]*_]*"
)
MARKER = re.compile(r"^(?:#{1,6}\s+|>\s*|[-*+]\s+)+")  # a heading's, a quote's or a bullet's


@dataclass(frozen=True, slots=True)
class Number:
    """A number in a derived document that the rules check."""

    text: str  # as the document writes it
    key: str  # as it is looked up in FREEZE and in the exceptions list
    line: int
    sentence: str


@dataclass(frozen=True, slots=True)
class _Token:
    start: int
    end: int
    key: str
    checked: bool  # False for a lone integer under 100 and for a year


def numbers(text: str) -> list[Number]:
    """The numbers in a derived document that the rules check, in order."""
    prose = _blank(text)
    scan = _unmark(prose)
    pairs = list(_pairs(scan))
    paired = {offset for pair in pairs for offset in range(pair.start, pair.end)}
    singles = [one for one in _singles(scan) if paired.isdisjoint(range(one.start, one.end))]
    blocks = _blocks(prose)
    line_starts = [0, *(offset + 1 for offset, char in enumerate(text) if char == "\n")]
    return [
        Number(
            text=" ".join(prose[token.start : token.end].split()),
            key=token.key,
            line=bisect.bisect_right(line_starts, token.start),
            sentence=_sentence(text, scan, blocks, token.start),
        )
        for token in sorted([*pairs, *singles], key=lambda token: token.start)
        if token.checked
    ]


def printed(text: str) -> frozenset[str]:
    """Every number and count pair a source prints, as keys; none is skipped as small or a year.

    The two numbers of a count pair are read on their own too.
    """
    scan = _unmark(_blank(text))
    return frozenset(token.key for token in itertools.chain(_singles(scan), _pairs(scan)))


def exception_keys(text: str) -> frozenset[str]:
    """The keys of an exceptions list: one number or count pair per line, then # and its source.

    Raises:
        ValueError: a line holds something other than one number or one count pair.
    """
    keys: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if pair := PAIR.fullmatch(entry):
            keys.add(_pair_key(pair))
        elif single := SINGLE.fullmatch(entry):
            keys.add(_key(single["sign"], single["digits"], single["percent"]))
        else:
            raise ValueError(f"line {number}: {entry!r} is not one number or one count pair")
    return frozenset(keys)


def unmatched(draft: str, source: str, exceptions: frozenset[str] = frozenset()) -> list[Number]:
    """The numbers in `draft` that `source` does not print and `exceptions` does not hold."""
    known = printed(source) | exceptions
    return [number for number in numbers(draft) if number.key not in known]


def _key(sign: str, digits: str, percent: str) -> str:
    return (MINUS if sign == "-" else sign) + digits + percent


def _pair_key(match: re.Match[str]) -> str:
    return f"{match['n']} of {match['m']}"


def _singles(scan: str) -> Iterator[_Token]:
    for match in SINGLE.finditer(scan):
        start, sign = match.start(), match["sign"]
        before = scan[start - 1 : start]
        if sign and before and before in "0123456789%":  # 0.27-0.31, 18.9%-21.2%: a range
            start, sign = start + 1, ""
        if not _alone(scan, start, match.end()):
            continue
        digits, percent = match["digits"], match["percent"]
        whole = digits.isdigit() and not percent
        small = whole and int(digits) < 100
        year = whole and not sign and len(digits) == 4 and 1900 <= int(digits) <= 2099
        yield _Token(start, match.end(), _key(sign, digits, percent), checked=not (small or year))


def _pairs(scan: str) -> Iterator[_Token]:
    for match in PAIR.finditer(scan):
        start, end = match.start(), match.end()
        letter, sign = scan[start - 2 : start - 1], scan[start - 1 : start]
        if sign in SIGNS and letter.isascii() and letter.isalpha():
            continue  # GPT-4/5: part of a name
        if not _alone(scan, start, end) or scan[end : end + 1] == "%":
            continue  # 1 of 18%: a number and a percentage
        yield _Token(start, end, _pair_key(match), checked=True)


def _word(char: str) -> bool:
    """Whether `char` can belong to a name such as L3 or GPT-5: an ASCII letter or digit."""
    return char.isascii() and char.isalnum()


def _alone(scan: str, start: int, end: int) -> bool:
    """Whether scan[start:end] stands alone: not part of a name, a time, a version or an ID."""
    before, after = scan[start - 1 : start], scan[end : end + 2]
    if _word(before) or before in (":", "#"):
        return False
    if before == "." and scan[start - 2 : start - 1].isdigit():  # 1.2.3, not vs.5.6% or ...35.8%
        return False
    return not (_word(after[:1]) or JOINED.match(after))


def _blank(text: str) -> str:
    """`text` with what is not read turned into spaces, so that offsets and lines stay put."""
    lines = text.split("\n")
    if lines[0].strip() == "---":  # YAML front matter: lines of YAML with a key, then --- or ...
        end = next((i for i in range(1, len(lines)) if lines[i].strip() in ("---", "...")), 0)
        yaml = lines[1:end]
        if end and all(map(YAML_LINE.match, yaml)) and any(map(YAML_KEY.match, yaml)):
            for i in range(end + 1):
                lines[i] = " " * len(lines[i])
    fence, quoted = "", False  # the open code block's fence, and whether it opened in a quote
    for i, line in enumerate(lines):
        quote = QUOTE.match(line)
        if fence and quoted and quote is None:
            fence = ""  # a code block in a quote ends with the quote
        body = line[quote.end() :] if quote is not None and (quoted or not fence) else line
        mark = FENCE.match(body)
        if fence:
            if mark is not None and mark[1].startswith(fence) and not body[mark.end() :].strip():
                fence = ""
            lines[i] = " " * len(line)
        elif mark is not None:
            fence, quoted = mark[1], quote is not None
            lines[i] = " " * len(line)
        elif quote is not None:
            lines[i] = " " * quote.end() + body
    prose = "\n".join(lines)
    for pattern in (COMMENT_OR_CODE, LINK_DEFINITION, LINK_TARGET, URL):
        prose = pattern.sub(_wipe, prose)
    return prose


def _wipe(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match[0])


def _unmark(prose: str) -> str:
    """`prose` without the digits that are not numbers: heading numbers, dates and references."""
    prose = SECTION_NUMBER.sub(lambda match: match[1] + " " * len(match[2]), prose)
    for pattern in (DATE, REFERENCE):
        prose = pattern.sub(_wipe, prose)
    return prose


def _blocks(prose: str) -> list[tuple[int, int]]:
    """The spans a sentence is looked for in: paragraphs, list items, headings, table cells."""
    blocks: list[tuple[int, int]] = []
    paragraph: tuple[int, int] | None = None
    offset = 0
    for line in prose.split("\n"):
        start, end = offset, offset + len(line)
        offset = end + 1
        row, heading = TABLE_ROW.match(line), HEADING.match(line)
        if paragraph and (not line.strip() or row or heading or LIST_ITEM.match(line)):
            blocks.append(paragraph)
            paragraph = None
        if not line.strip():
            continue
        if row:
            bounds = [*(pipe.start() for pipe in PIPE.finditer(line)), len(line)]
            for left, right in itertools.pairwise(bounds):
                cell = line[left + 1 : right]
                if cell.strip() and not DIVIDER.fullmatch(cell):
                    blocks.append((start + left + 1, start + right))
        elif heading:
            blocks.append((start, end))
        else:
            paragraph = (paragraph[0] if paragraph else start, end)
    if paragraph:
        blocks.append(paragraph)
    return blocks


def _sentence(text: str, scan: str, blocks: list[tuple[int, int]], position: int) -> str:
    """The sentence around `position`, looked for in the block that holds it."""
    i = bisect.bisect_right(blocks, position, key=lambda block: block[0]) - 1
    if i >= 0 and position < blocks[i][1]:
        start, end = blocks[i]
    else:  # in no block: the line
        start, end = text.rfind("\n", 0, position) + 1, text.find("\n", position)
        end = len(text) if end < 0 else end
    first = start
    for match in SENTENCE_END.finditer(scan, start, end):
        if match.end() <= position:
            start = match.end()
        else:
            end = match.end()
            break
    fragment = re.sub(r"\n[ \t]*(?:>[ \t]?)*", " ", COMMENT.sub(" ", text[start:end]))
    sentence = " ".join(fragment.split()).replace("\\|", "|")
    return MARKER.sub("", sentence) if start == first else sentence


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"{path}: not UTF-8 text ({error.reason})") from error


def _listed(path: Path) -> frozenset[str]:
    text = _read(path)
    try:
        return exception_keys(text)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error


def main(argv: Sequence[str] | None = None) -> int:
    """Check each FILE; return 0 when every number is found, 1 when one is not, 2 on an error."""
    parser = argparse.ArgumentParser(
        prog="mise run numbers --",
        description="List the numbers in each FILE that the freeze summary does not print as "
        "written. The rules are in docs/number-check.md.",
    )
    parser.add_argument("files", nargs="+", type=Path, metavar="FILE", help="Markdown or text")
    parser.add_argument(
        "--exceptions",
        action="append",
        default=[],
        type=Path,
        metavar="LIST",
        help="numbers from outside FREEZE, one per line with its source after #; repeatable",
    )
    parser.add_argument(
        "--freeze",
        type=Path,
        default=FREEZE,
        metavar="PATH",
        help="the file to check against (default: results/FREEZE-2026-11-30.md)",
    )
    args = parser.parse_args(argv)
    try:
        keys = printed(_read(args.freeze))
        excepted = frozenset(key for path in args.exceptions for key in _listed(path))
        drafts = [(path, _read(path)) for path in args.files]
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    found = listed = missing = 0
    for path, text in drafts:
        for number in numbers(text):
            if number.key in keys:
                found += 1
            elif number.key in excepted:
                listed += 1
            else:
                missing += 1
                print(f"{path}:{number.line}: {number.text}: {number.sentence}")
    name = args.freeze.relative_to(ROOT) if args.freeze.is_relative_to(ROOT) else args.freeze
    sys.stdout.flush()  # the count after the list, also when both go through a pipe
    print(
        f"{found + listed + missing} checked: {found} in {name}, {listed} in the exceptions list, "
        f"{missing} in neither.",
        file=sys.stderr,
    )
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
