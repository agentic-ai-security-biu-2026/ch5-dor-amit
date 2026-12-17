"""Token generator: ``python -m watchtower.identity generate``.

Prints one ``NAME=value`` line per identity token. Redirect into your local .env
(gitignored). Never commit the output. Do not paste real values into docs or tests.
"""
from __future__ import annotations

import secrets
import sys

from .registry import TOKEN_ENV


def main(argv: list[str]) -> int:
    if argv != ["generate"]:
        print("usage: python -m watchtower.identity generate", file=sys.stderr)
        return 2
    for env_name in TOKEN_ENV.values():
        print(f"{env_name}={secrets.token_hex(32)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
