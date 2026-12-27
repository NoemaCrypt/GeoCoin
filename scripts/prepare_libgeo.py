#!/usr/bin/env python3
"""Prepare the pinned standalone SDK without modifying existing source or build trees."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from release_bundle import libgeo_source

SDK_TAG = "v0.3.1"
SDK_COMMIT = "120164031a88cd267aaa2bf85498a2e3421e8e8d"
SDK_URL = "https://github.com/NoemaCrypt/libgeo.git"


def verify(path: Path):
    if not (path / ".git").exists():
        raise ValueError(f"{path} is not an SDK checkout. Set LIBGEO_SOURCE_DIR to an unused directory.")
    revision = subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
    if revision != SDK_COMMIT:
        raise ValueError(f"Expected libgeo {SDK_TAG} ({SDK_COMMIT}), got {revision} in {path}")
    subprocess.run(["git", "-C", path, "diff", "--quiet", "HEAD", "--"], check=True)


def prepare(path: Path):
    if path.exists():
        verify(path)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent, prefix="libgeo-") as temp:
            checkout = Path(temp) / "sdk"
            subprocess.run(["git", "clone", "--depth", "1", "--branch", SDK_TAG, SDK_URL, checkout], check=True)
            verify(checkout)
            subprocess.run(["git", "-C", checkout, "submodule", "update", "--init", "--recursive"], check=True)
            checkout.rename(path)
    status = subprocess.check_output(["git", "-C", path, "submodule", "status", "--recursive"], text=True)
    if any(not line.startswith(" ") for line in status.splitlines()):
        raise ValueError(f"Check submodule revisions in {path} and initialize missing submodules")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path-only", action="store_true", help="Print the selected directory without fetching")
    args = parser.parse_args()
    path = libgeo_source()
    if not args.path_only:
        try:
            prepare(path)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            parser.exit(1, f"libgeo setup failed: {exc}\n")
    print(path)


if __name__ == "__main__":
    main()
