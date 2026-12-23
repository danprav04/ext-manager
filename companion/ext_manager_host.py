#!/usr/bin/env python3
"""Executable entrypoint for the ExtManager Chrome Native Messaging host."""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from extmanager.host import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
