# AGENTS.md — tara-capstone

Instructions for AI coding agents (Claude Code, Cursor, Codex, …) working in this repo.

## Context first

If `_context/` exists (a link to the project's notes in the owner's Personal OS), read these before changing code:

1. `_context/README.md` — goal, scope, status
2. `_context/requirements.md`
3. `_context/architecture.md`
4. `_context/decisions.md` — settled decisions; do not reverse one silently

`_context/` is private and git-ignored: never copy its content into the repo, commits, or PR text, and never send it to another AI provider, website or service (no third parties).

## Commands

The toolchain is pinned in `mise.toml`. Use these, not language-specific commands:

| Task | Command |
|---|---|
| Install dependencies | `mise run setup` |
| Run locally | `mise run dev` |
| Tests | `mise run test` |
| Lint + format check | `mise run lint` |
| Auto-format / fix | `mise run fmt` |
| Build | `mise run build` |
| Everything CI runs | `mise run ci` |

Before you say a change is done: `mise run ci` must pass.

## Workflow

For anything beyond a small fix:

1. **Plan first** — files, approach, tests, risks — and get the owner's OK before editing.
2. **Tests first** — a failing test (or an eval case in `evals/` for AI behaviour) that defines done.
3. **Implement** the smallest change that passes. `mise run ci` must pass; if the repo defines `mise run eval` and prompts, models or retrieval changed, run it and compare with the last results.
4. **Review the diff** before committing. In Claude Code: the `reviewer` subagent; the whole loop is `/feature <task>`.

## Conventions

- Stack, layout and conventions: see README.md.
- Small, focused changes; one concern per commit, Conventional Commits (`feat:`, `fix:`, `refactor:` …).
- New behaviour needs tests; bug fixes start with a failing test.
- Do not add a dependency without saying why; prefer the standard library.
- Never commit secrets, `.env`, or `_context`. Config comes from environment variables (documented in `.env.example`).
- Never read secrets: do not run `secret get`, `security find-generic-password` or `security dump-keychain -d`, and never print environment variables that hold keys. If a command needs secrets, ask the owner to run it with `with-secrets`.

## Ask before

- Changing public APIs, the data model, or anything recorded in `_context/decisions.md`
- Changing CI, the Dockerfile, or `mise.toml` tool versions
- Deleting files you did not create
