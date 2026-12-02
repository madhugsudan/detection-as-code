#!/usr/bin/env python3
"""Run every tests/*.test.yml: each rule must fire on its attack samples and
stay silent on its benign samples. Samples that are missing (or still TODO)
are reported as SKIP, so the suite works before datasets are fetched.

Exit code 1 if any test FAILs (or if --strict and anything was skipped).
"""
import argparse
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from chainsaw_util import ROOT, hunt  # noqa: E402

DATA = ROOT / "datasets"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="treat skipped samples as failures")
    args = ap.parse_args()

    passed = failed = skipped = 0
    for test_file in sorted((ROOT / "tests").glob("*.test.yml")):
        spec = yaml.safe_load(test_file.read_text())
        rule_path = ROOT / spec["rule"]
        title = yaml.safe_load(rule_path.read_text())["title"]
        print(f"\n== {title}  ({spec['rule']})")
        for expect, key in ((True, "must_match"), (False, "must_not_match")):
            for sample in spec.get(key) or []:
                path = DATA / sample
                if "TODO" in sample or not path.exists():
                    print(f"  SKIP  {key:15} {sample} (sample not available)")
                    skipped += 1
                    continue
                hits = [d for d in hunt(path, rule_path) if d.get("name") == title]
                ok = bool(hits) == expect
                status = "PASS" if ok else "FAIL"
                print(f"  {status}  {key:15} {sample} ({len(hits)} hits)")
                passed += ok
                failed += not ok

    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    sys.exit(1 if failed or (args.strict and skipped) else 0)


if __name__ == "__main__":
    main()
