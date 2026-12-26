#!/usr/bin/env python3
"""Rebuild vendor/ reproducibly from requirements-vendor.txt.

Calibre has no pip, so third-party deps are bundled into vendor/ and added to
sys.path at load time (see __init__.py). This script is the ONLY supported way
to populate vendor/: it wipes the folder and reinstalls exactly the pinned set
in requirements-vendor.txt, so unused or unaudited packages cannot drift in.
That file is generated from requirements-vendor.in, which has the command.

Usage:
    python scripts/vendor.py           # rebuild vendor/ for the current platform
    python scripts/vendor.py --check   # list what would be installed, no changes

Cross-platform note: pip installs wheels for the interpreter/platform you run
it on. Build vendor/ with the same major Python (and, for the Linux Secret
Service backend, on Linux) that your target Calibre uses.
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor"
REQS = ROOT / "requirements-vendor.txt"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="show the resolved requirements without modifying vendor/")
    args = ap.parse_args()

    if not REQS.is_file():
        sys.exit(f"missing manifest: {REQS}")

    if args.check:
        print(f"Would rebuild {VENDOR} from {REQS.name}:\n")
        print(REQS.read_text(encoding="utf-8"))
        return

    if VENDOR.exists():
        print(f"Removing existing {VENDOR} ...")
        shutil.rmtree(VENDOR)
    VENDOR.mkdir(parents=True)

    cmd = [
        sys.executable, "-m", "pip", "install",
        "--no-compile",            # no .pyc; Calibre compiles on load
        "--require-hashes",        # refuse anything not in the lock file
        "--no-deps",
        "--only-binary=:all:",
        "--target", str(VENDOR),
        "-r", str(REQS),
    ]
    print("Running:", " ".join(cmd))
    result = subprocess.run(cmd)
    if result.returncode != 0:
        sys.exit(result.returncode)
    print(f"\nvendor/ rebuilt from {REQS.name}.")


if __name__ == "__main__":
    main()
