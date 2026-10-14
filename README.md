# tara-capstone

> TODO: one sentence — what this does and for whom.

## Quick start

```bash
mise install        # Python 3.14 + uv, pinned in mise.toml
mise run setup      # create .venv, install dependencies
mise run dev        # run
mise run ci         # lint + test + build, exactly like CI
```

## Commands

| Command | Does |
|---|---|
| `mise run setup` | `uv sync` — create `.venv` and install deps |
| `mise run dev` | run the app |
| `mise run test` | pytest |
| `mise run lint` | ruff check + ruff format --check + mypy (strict) |
| `mise run fmt` | ruff fix + format |
| `mise run build` | wheel + sdist into `dist/` |
| `mise run docker:build` | container image |

Add a dependency: `uv add <package>` (dev-only: `uv add --dev <package>`).

## Stack

Python 3.14 · uv (deps, venv, build) · ruff (lint + format) · mypy (strict) · pytest · Docker (multi-stage, non-root).

## Layout

```
src/tara_capstone/   package code (src layout)
tests/                        pytest tests
pyproject.toml                metadata, deps, tool config
mise.toml                     toolchain + tasks
```

## Deploy

Push a tag `vX.Y.Z` → GitHub Actions builds a `linux/amd64` + `linux/arm64` image to `ghcr.io/<owner>/tara-capstone`. Run it anywhere that runs containers.

## Licence

MIT
