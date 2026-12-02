#!/usr/bin/env python3
"""List dataset .evtx files whose path contains every keyword given.

Usage: python tools/find_samples.py lsass
       python tools/find_samples.py powershell encoded
"""
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent / "datasets"
keywords = [k.lower() for k in sys.argv[1:]]
if not keywords:
    sys.exit(__doc__)
for p in sorted(root.rglob("*.evtx")):
    rel = p.relative_to(root).as_posix()
    if all(k in rel.lower() for k in keywords):
        print(f"{p.stat().st_size // 1024:>7} KB  {rel}")
