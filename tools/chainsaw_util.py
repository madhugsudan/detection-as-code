"""Shared helpers for running Chainsaw (https://github.com/WithSecureLabs/chainsaw)."""
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def chainsaw_paths():
    """Find the chainsaw binary and its Sigma mapping file.

    Set CHAINSAW and CHAINSAW_MAPPING to override. By default this looks in
    bin/chainsaw/ (where tools/install_chainsaw.sh puts it) and then on PATH.
    """
    exe = os.environ.get("CHAINSAW") or str(ROOT / "bin/chainsaw/chainsaw")
    if not Path(exe).exists():
        exe = shutil.which("chainsaw")
    if not exe:
        raise SystemExit("chainsaw not found: run tools/install_chainsaw.sh or set CHAINSAW")
    mapping = os.environ.get("CHAINSAW_MAPPING") or str(
        Path(exe).resolve().parent / "mappings/sigma-event-logs-all.yml")
    if not Path(mapping).exists():
        raise SystemExit(f"Sigma mapping not found at {mapping}: set CHAINSAW_MAPPING")
    return exe, mapping


def hunt(log_path, rules_path):
    """Run Sigma rules against an .evtx file or folder; return a list of detections."""
    exe, mapping = chainsaw_paths()
    cmd = [exe, "hunt", str(log_path), "-s", str(rules_path),
           "--mapping", mapping, "--json", "-q"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"chainsaw failed ({res.returncode}): {res.stderr.strip()}")
    out = res.stdout.strip()
    return json.loads(out) if out else []
