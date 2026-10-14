# tara-capstone

> Capstone research project for TARA 2026 (Technical Alignment Research Accelerator, ARENA curriculum). Research question: _to be chosen_. Code, experiments and results live here; the write-up is published separately.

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

Add a dependency: `uv add <package>` (dev-only: `uv add --dev <package>`). A typical interpretability stack, once the question is set: `uv add torch transformer-lens einops jaxtyping numpy plotly`. If a library has no wheels for Python 3.14 yet, pin an older Python in `mise.toml` and `requires-python`.

## Research workflow

1. Question and constraints first, then the design: what must be true, which variables matter, what result would change my mind.
2. Each experiment states its **prediction before it runs** (`experiments/README.md`).
3. Stable code moves from notebooks into `src/tara_capstone/` with tests; results are reproducible from a command.
4. Compare results with predictions; the write-up explains both.

Check TARA's rules on sharing course material before making this repository public.

## Stack

Python 3.14 · uv (deps, venv, build) · ruff (lint + format) · mypy (strict) · pytest · Docker (multi-stage, non-root).

## Layout

```
src/tara_capstone/   package code (src layout)
tests/               pytest tests
notebooks/           exploration (NN-topic.ipynb)
experiments/         one script or folder per experiment: question, prediction, run, result
results/             small curated results (tables, plots); large outputs → outputs/ or data/ (git-ignored)
pyproject.toml                metadata, deps, tool config
mise.toml                     toolchain + tasks
```

## Deploy

Push a tag `vX.Y.Z` → GitHub Actions builds a `linux/amd64` + `linux/arm64` image to `ghcr.io/<owner>/tara-capstone`. Run it anywhere that runs containers.

## Licence

MIT
