#!/usr/bin/env python3
"""Create a distributable source ZIP without using CI."""
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT.parent / "UltimateAdBlockerChrome.zip"
EXCLUDE_DIRS = {".git", "__pycache__", "_metadata", "cache"}
EXCLUDE_SUFFIXES = {".pyc", ".crx", ".pem", ".zip"}


def include(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    if any(part in EXCLUDE_DIRS for part in rel.parts):
        return False
    if path.name == ".privacy-exclusions" or path.suffix in EXCLUDE_SUFFIXES:
        return False
    return path.is_file()


def main() -> int:
    files = sorted(path for path in ROOT.rglob("*") if include(path))
    if OUT.exists():
        OUT.unlink()
    with zipfile.ZipFile(OUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            zf.write(path, "UltimateAdBlockerChrome/" + path.relative_to(ROOT).as_posix())
    data = OUT.read_bytes()
    report = {
        "zip": str(OUT),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entries": len(files),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
