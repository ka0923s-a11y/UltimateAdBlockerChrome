#!/usr/bin/env python3
"""Download upstream filter lists into filters/cache without using GitHub Actions."""
from __future__ import annotations

import concurrent.futures
import json
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "filters" / "cache"


def download(name: str, url: str) -> tuple[str, int, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "UltimateBlockerChrome/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()
    if len(data) < 100:
        raise RuntimeError(f"{name}: suspiciously small response ({len(data)} bytes)")
    target = CACHE / name
    tmp = CACHE / (name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(target)
    return name, len(data), url


def main() -> int:
    config = json.loads((ROOT / "filters" / "sources.json").read_text())
    CACHE.mkdir(parents=True, exist_ok=True)
    jobs = {
        name: item["url"]
        for name, item in config.get("lists", {}).items()
        if item.get("url")
    }
    started = time.time()
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(download, name, url): name for name, url in jobs.items()}
        for future in concurrent.futures.as_completed(futures):
            try:
                name, size, _ = future.result()
                print(f"{name}: {size} bytes")
            except Exception as error:
                failures.append((futures[future], str(error)))
    if failures:
        for name, error in failures:
            print(f"ERROR {name}: {error}")
        return 1
    print(f"downloaded {len(jobs)} lists in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
