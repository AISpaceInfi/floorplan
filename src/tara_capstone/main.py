"""Entry point."""

import os


def greet(name: str) -> str:
    """Return a greeting for ``name``."""
    return f"Hello, {name}!"


def main() -> None:
    print(greet(os.environ.get("USER", "world")))


if __name__ == "__main__":
    main()
