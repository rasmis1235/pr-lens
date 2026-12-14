"""Module entrypoint for python -m pr_lens."""

from __future__ import annotations

import sys

from pr_lens.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
