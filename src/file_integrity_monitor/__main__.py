"""Module entry point for ``python -m file_integrity_monitor``."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
