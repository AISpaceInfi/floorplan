---
name: feature
description: Build one feature or fix end to end — context, plan I confirm, failing test, implementation, mise run ci and evals, review, commit and log.
argument-hint: <what to build or fix>
disable-model-invocation: true
---
# Feature — one change, end to end

Task: $ARGUMENTS

Follow these steps in order. Stop where a step says to wait.

1. **Size check.** If the task has more than one concern or looks bigger than about a day, propose how to split it and wait for my choice.
2. **Context.** If `_context/` exists, read `README.md`, `requirements.md`, `architecture.md` and `decisions.md` there. Read the code you will touch and its tests. Make no edits yet.
3. **Plan, then wait.** Write a short plan: files to change, approach, the tests that will prove it, risks, and what is out of scope. Note any conflict with `_context/decisions.md`. Wait for me to confirm or edit the plan.
4. **Branch.** If on `main`, create `feat/<slug>` or `fix/<slug>`.
5. **Failing test first.** Add the test(s) — or eval cases in `evals/` when the change is AI behaviour — and run `mise run test` (or `mise run eval`). Show that they fail for the right reason.
6. **Implement.** The smallest change that makes them pass, following `AGENTS.md`. No unrelated refactors.
7. **Verify.** `mise run ci` must pass. If the repo defines `mise run eval`, run it and compare with the last stored results. For a service or UI, run `mise run dev` and check the behaviour; say exactly what you checked.
8. **Review.** Run the `reviewer` subagent on the change. Fix real findings; tell me which ones you did not fix and why.
9. **Commit.** One Conventional Commit (`feat:` / `fix:` …) whose body says why. Show me the message. Do not push or open a PR unless I ask.
10. **Log.** If `_context/log.md` exists and the change produced evidence — a decision, a difficulty overcome, a result or number — append one tagged line under today's `## YYYY-MM-DD` heading (create it if missing), using the tags listed at the top of that file. Skip routine changes.
11. **Learn.** If I corrected you during this task in a way that will happen again, propose a one-line rule for `CLAUDE.md` › *Rules learned in this repo*.
