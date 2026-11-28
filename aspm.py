#!/usr/bin/env python3
"""AspmSeeker launcher — run ``python aspm.py audit <path>``.

No installation needed; Python 3.10+ stdlib only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aspmseeker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
