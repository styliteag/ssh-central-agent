#!/usr/bin/env python3
"""Run the SCA installer: ./install.py [--check] [--diff] (same as python3 -m sca.install)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sca.install import main  # noqa: E402

if __name__ == "__main__":
    main()
