#!/usr/bin/env python3
"""Compatibility entry point for the Android forensic analysis CLI."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).parent.resolve()
SRC_DIR = ROOT_DIR / "src"
if SRC_DIR.exists() and str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipedpy.cli.main import app  # noqa: E402, I001


if __name__ == "__main__":
    app()
