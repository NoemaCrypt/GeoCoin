#!/usr/bin/env python3
"""Package the three validated profiles as a single platform download."""

import argparse
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import zipfile

from release_bundle import ROOT, check, entries

PROFILES = {"Portable": "user", "Admin": "admin", "SDK": "sdk"}
PLATFORMS = {
    "windows-x64-static": "windows", "linux-x86_64": "linux",
    "linux-aarch64": "linux", "macos-arm64": "macos",
}


def build(stage, output, target, commit, source_patch=None):
    platform = PLATFORMS[target]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("A full source Git SHA is required")
    if source_patch is not None and not re.fullmatch(r"[0-9a-f]{64}", source_patch):
        raise ValueError("Invalid source patch SHA256")
    is_zip = platform == "windows"
    suffix = ".zip" if is_zip else ".tar.gz"
    if not output.name.endswith(suffix) or output.resolve().is_relative_to(stage.resolve()):
        raise ValueError(f"Output must be a {suffix} file outside the staging directory")

    files = {"LICENSE.txt": ROOT / "LICENSE"}
    for folder, profile in PROFILES.items():
        source = stage / folder
        if not source.is_dir() or source.is_symlink():
            raise ValueError(f"Missing staged profile: {folder}")
        if platform == "macos":
            from package_portable_macos import check_bundle
            check_bundle(source, profile)
        else:
            check(source, profile, platform)
        for name in sorted(entries(source)):
            files[f"{folder}/{name}"] = source / name
    gpu = "Portable/bin/geocoin-gpu-miner" + (".exe" if is_zip else "")
    if gpu not in files:
        raise ValueError("Release requires the GPU miner in Portable")
    version = re.search(r"(?m)^project\(GeoCoin VERSION ([0-9.]+) ",
                        (ROOT / "CMakeLists.txt").read_text(encoding="utf-8"))
    if version is None:
        raise ValueError("Could not read the GeoCoin version")
    metadata = {"version": version[1], "platform": target, "source_commit": commit, "profiles": PROFILES}
    if source_patch is not None:
        metadata["source_patch_sha256"] = source_patch
    manifest = (json.dumps(metadata, indent=2) + "\n").encode("utf-8")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".geocoin-archive-", dir=output.parent) as temp:
        pending = Path(temp) / output.name
        if is_zip:
            with zipfile.ZipFile(pending, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, path in files.items():
                    archive.write(path, name)
                archive.writestr("RELEASE.json", manifest)
            with zipfile.ZipFile(pending) as archive:
                names = archive.namelist()
                if archive.testzip() is not None:
                    raise ValueError("ZIP integrity check failed")
        else:
            def normalize(info):
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                return info

            with tarfile.open(pending, "w:gz") as archive:
                for name, path in files.items():
                    archive.add(path, name, recursive=False, filter=normalize)
                info = tarfile.TarInfo("RELEASE.json")
                info.size = len(manifest)
                archive.addfile(info, io.BytesIO(manifest))
            with tarfile.open(pending, "r:gz") as archive:
                members = archive.getmembers()
                if any(not entry.isfile() for entry in members):
                    raise ValueError("Unexpected non-file archive entry")
                names = [entry.name for entry in members]
        if sorted(names) != sorted([*files, "RELEASE.json"]):
            raise ValueError("Unexpected combined archive entries")
        pending.replace(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-patch-sha256")
    args = parser.parse_args()
    try:
        build(args.stage, args.output, args.platform, args.source_commit, args.source_patch_sha256)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"GeoCoin archive: {error}\n")
    print(args.output)


if __name__ == "__main__":
    main()
