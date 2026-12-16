# The number check

`results/FREEZE-2026-11-30.md` is the single source for the numbers this project publishes. The
number check lists each number in a derived document, such as an article, a talk script or notes,
that FREEZE does not print as written, so that a re-rounded, mistyped or out-of-date number is
found before the document goes out.

```
mise run numbers -- FILE [FILE ...] [--exceptions LIST] [--freeze PATH]
```

For each number that FREEZE does not print and no exceptions list holds, it writes one line to
standard output: the file, the line, the number as the document writes it, and the sentence it is
in. A count on standard error says how many numbers it checked and where it found them. It exits
with 0 when it found every number, 1 when it did not, and 2 when a file cannot be read or an
exceptions list has a line it cannot read; on 1 and 2, mise adds a line of its own,
`[numbers] ERROR task failed`. mise runs the task in the repository's root, so give paths from
there, or absolute ones. `--freeze` checks against another file.

```
$ mise run numbers -- tests/samples/number_check/draft.md --exceptions tests/samples/number_check/exceptions.txt
tests/samples/number_check/draft.md:10: 19%: Fitted to honest runs, the allowlist flags 19% of successful attacks and 5.5% of honest runs, a gap of +13.4 pp [+8.4, +18.5].
tests/samples/number_check/draft.md:11: 6.5: On matched tasks the gap falls by 6.5 pp, to +6.9 pp.
tests/samples/number_check/draft.md:16: 6 of 6: It landed 6 of 6 with it off.
tests/samples/number_check/draft.md:18: 1322: On top of GPT-5 Nano, the gate adds 1.7% of 1322 successful attacks.
16 checked: 11 in results/FREEZE-2026-11-30.md, 1 in the exceptions list, 4 in neither.
```

FREEZE prints 18.9%, not 19%. It prints +13.4 pp and +6.9 pp but not their difference. It has
5 of 6 in each arm, not 6 of 6, and it writes 1,322 with its comma. The sample's survey is made
up: its 64% stands for a number from a source outside FREEZE, so the exceptions list holds it.

## Rules

1. **A number matches only as written.** Percentages, decimals, numbers with thousands separators
   and whole numbers from 100 up are looked up exactly as the document writes them: `19%` does not
   match `18.9%`, `35.70%` does not match `35.7%`, `1322` does not match `1,322`, `.27` does not
   match `0.27`, and `13.4` does not match `+13.4`. The sign and the percent sign are part of the
   number. A hyphen before a number reads as FREEZE's minus sign, so `-3.8` matches `−3.8`; a
   hyphen right after a number or a percent sign marks a range, so `18.9%-21.2%` is read as 18.9%
   and 21.2%. A number is read next to a slash (`0.27/0.31`), after an ellipsis or an
   abbreviation's dot (`vs.5.6%`) and inside emphasis (`_19.6%_`).
2. **A count matches as a whole.** `7 of 12`, `7 out of 12` and `7/12` are one count, and it
   matches when FREEZE prints the same count in any of the three forms; `of` may have capitals, as
   in a heading's `12 Of 16`. Its two numbers are not looked up on their own. A count may wrap
   onto the next line, also inside a quote, and two counts joined by a slash (`8 of 12/7 of 13`)
   are two counts. `Of the 30 runs, 25 passed` is not a count, and in `1 of 18%` the percentage is
   a number of its own.
3. **Small numbers and years are not checked.** A whole number under 100 on its own, with or
   without a sign, and a year, a number from 1900 to 2099 written with no comma, sign or percent
   sign, are skipped.
4. **Some digits are not numbers.** These are skipped:
   - digits with a letter or a digit right before or after them, or a letter and a hyphen before
     them: `L3`, `v3.3`, `GPT-5.4`, `GPT-4/5`, `120B`, `12th`, a commit ID such as `4b6e4e7`;
   - times and line references (`0:27`, `notes.md:63`), versions (`1.2.3`), numbers after `#`
     (`#155`), and dates written with slashes whose first two parts can be a day and a month
     (`12/10/2026`, `2026/12/10`), with no `%` after them. `52/50/47` is read, and a date such as
     `2026-12-16` reads as a year and two small numbers;
   - a heading's own number: `4.2` in `## 4.2 Results`, `7` in `## 7. Deviations`. A number that
     opens a heading is its own number when it has one or two digits, or parts of one or two digits
     joined by dots, and what follows it starts with neither a lowercase letter nor `of`.
     `## 155 Tasks`, `## 13.4 pp apart`, `## 12 Of 16 Landed` and `## 0.31 Gap` are read;
   - a reference to a part of a text, with a range after it: `§7.1–7.4`, `Section 4.2`, `Table 2`,
     `Figure 3`, `lines 205–245`. A line reference is a whole number, no reference has a thousands
     separator, and a number with `%` after it is never a reference. `Figure` and `Fig.` count only
     with a capital F, since in "the headline figure 155" the figure is a number.
5. **Some text is not read:** code spans, also when they wrap onto the next line, and fenced code
   blocks; a code block in a quote ends with the quote. Also HTML comments, link targets, link
   definitions and bare URLs, and YAML front matter: lines of YAML, at least one of them a key,
   between a first line of `---` and a line of `---` or `...`. Footnotes are read. Notes for the
   author, such as a comment that cites FREEZE's line numbers, can go in a comment.
6. **An exceptions list holds numbers from other sources.** It has one number or one count per
   line, written as the document writes it, with `#` and the source after it:

   ```
   64%        # the sample's survey (made up)
   12 of 40   # a count from another paper, with its citation
   ```

   Blank lines and lines that hold only a comment are skipped. A line that holds anything other
   than one number or one count stops the check with exit code 2, so that a mistyped entry cannot
   go quietly unused. `--exceptions` can be given more than once.
7. **FREEZE is read by the same rules,** except that none of its numbers is skipped as small or as
   a year, and the two numbers of a count it prints are read on their own too.

## What it cannot find

- **A number used for something else.** The check finds that FREEZE prints the same string, not
  that it means the same thing there. A percentage quoted for the wrong model or level passes when
  FREEZE prints it elsewhere.
- **A wrong small number.** Whole numbers under 100 are not checked, so a wrong 25 in
  `Of the 30 runs, 25 passed` passes. A count written as `25 of 30` is checked.
- **Numbers in words and claims in words:** `seven out of twelve`, a file format, the order of
  events.
- **A number with a unit written straight after it,** such as `13.4pp` or `17.5GB`: it reads as
  part of a word. Write the space, as FREEZE does.
- **A statistic that opens a heading and looks like the heading's own number,** such as `13.4` in
  `## 13.4 Points`.
- **A year-like number written without its comma:** `2098` reads as a year.

It also looks up some numbers that are not results: the second reference in
`Sections 4.2 and 4.3`, a date with no year such as `12/10`, which reads as a count, and numbers in
an indented code block. Fence the code; for the rest, an exceptions entry with a note says why.

The sentence it shows is found by punctuation, so an abbreviation such as `e.g.` can end it early;
the file and line are exact.
