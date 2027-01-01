#!/usr/bin/env python3
"""Validate YAML syntax for workflow files (and any paths given).

Usage: python scripts/validate_yaml.py [path ...]
With no arguments it validates ``.github/workflows/``.
Also sanity-checks that workflow files define jobs.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


def collect(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths or [".github/workflows"]:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.glob("*.yml")))
            files.extend(sorted(path.glob("*.yaml")))
        elif path.is_file():
            files.append(path)
        else:
            print(f"validate_yaml: path not found: {path}")
    return files


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    files = collect(args)
    if not files:
        print("validate_yaml: no YAML files found")
        return 1
    failures = 0
    for path in files:
        try:
            parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            print(f"INVALID YAML: {path}")
            failures += 1
            continue
        if path.parent.name == "workflows":
            if not isinstance(parsed, dict) or not isinstance(parsed.get("jobs"), dict):
                print(f"INVALID WORKFLOW (no jobs mapping): {path}")
                failures += 1
                continue
        print(f"OK: {path}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
