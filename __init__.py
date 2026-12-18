"""Terminal SQL injection helper for authorized labs and CTF targets."""

from pathlib import Path

# Make ``python sqli_helper\\run.py`` and the console module share one import
# root (the folder containing the package). Normal ``python -m sqli_helper``
# execution already has this directory on sys.path.
ROOT = str(Path(__file__).resolve().parent.parent)
if ROOT not in __import__("sys").path:
    __import__("sys").path.insert(0, ROOT)

__version__ = "0.5.0"
