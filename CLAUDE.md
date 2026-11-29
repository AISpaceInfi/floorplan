@AGENTS.md

## Checks learned in this repo

<!-- One line per lesson from a mistake I had to correct (Personal OS ADR 0026). First make the mistake impossible by design, or add a check whose message names the root cause and the right way: a lint rule, type, test, directory boundary, settings rule, hook or CI step. Then write one line naming it, e.g. "No literal \n in Markdown → hook: no-literal-newline". Only what needs judgement stays prose, marked "(judgement: …)"; a prose line broken twice becomes a check. Rules for any agent belong in AGENTS.md. Prune lines that no longer apply: every line here is loaded into every session. -->

- (judgement: from the 30 Nov results freeze to 12 Dec, a check may add tests, hooks or settings but never change code that produces results; anything else goes to `_context/log.md` for after 12 Dec)
