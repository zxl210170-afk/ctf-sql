"""Double-click/script launcher for the helper inside its own folder.

Run from anywhere:  python run.py  (or double-click run.cmd on Windows).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent.parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from sqli_helper.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
