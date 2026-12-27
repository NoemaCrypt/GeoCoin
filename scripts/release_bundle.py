#!/usr/bin/env python3
"""Stage and validate the explicit file lists of GeoCoin release bundles."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def libgeo_source(root=ROOT):
    if os.environ.get("LIBGEO_SOURCE_DIR"):
        return Path(os.environ["LIBGEO_SOURCE_DIR"]).resolve()
    # CI checks out the SDK at libgeo/. Older trees may contain only libgeo/out.
    if (root / "libgeo/CMakeLists.txt").is_file():
        return root / "libgeo"
    return root / "out/deps/libgeo"


def manifest(root=ROOT):
    data = json.loads((root / "config/release-bundles.json").read_text(encoding="utf-8"))
    if data["version"] != 1:
        raise ValueError("Unsupported release bundle manifest version")
    return data


def relative_path(name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise ValueError(f"Invalid bundle path: {name}")
    return path


def stage(root, output, build, profile, platform):
    data = manifest(root)
    spec = data["profiles"][profile]
    extension = ".exe" if platform == "windows" else ""
    copies = {**data["common_files"], **spec["files"]}
    # Check every required input before writing the payload.
    binaries = []
    for name in spec["required_binaries"] + spec["optional_binaries"]:
        source = build / (name + extension)
        if not source.is_file():
            if name in spec["required_binaries"]:
                raise ValueError(f"Required release binary is missing: {source}")
            continue
        binaries.append((source, "bin/" + source.name))
    sources = []
    for src, dst in copies.items():
        path = relative_path(src)
        if path.parts[0] == "libgeo":
            source = libgeo_source(root) / path.relative_to("libgeo")
        else:
            source = root / path
        sources.append((source, str(relative_path(dst))))
    for source, _ in sources:
        if not source.is_file():
            raise ValueError(f"Required release file is missing: {source}")
    output.mkdir(parents=True, exist_ok=True)
    for source, destination in sources + binaries:
        target = output / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def notices(output, platform, libraries, dependencies_root=None):
    target = output / "licenses/dependencies"
    sources = {}
    if platform == "linux":
        for library in libraries:
            paths = [str(library), str(library.resolve())]
            result = subprocess.run(["dpkg-query", "--search", *paths], capture_output=True, text=True)
            for line in result.stdout.splitlines():
                owner = line.split(": ", 1)[0].split(":", 1)[0]
                if re.fullmatch(r"[a-z0-9][a-z0-9+.\-]*", owner):
                    source = Path("/usr/share/doc") / owner / "copyright"
                    if source.is_file():
                        sources[owner + ".txt"] = source
        for source in Path("/usr/share/common-licenses").glob("*"):
            if source.is_file():
                sources["license-" + source.name + ".txt"] = source
    elif dependencies_root is not None:
        for source in (dependencies_root / "share").glob("*/copyright"):
            if source.is_file():
                sources[source.parent.name + ".txt"] = source
    for name, source in sources.items():
        if not re.fullmatch(r"[A-Za-z0-9_.+\-]+\.txt", name):
            raise ValueError(f"Invalid dependency notice name: {name}")
        target.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target / name)
    return len(sources)


def entries(source):
    """Read metadata only: archive validation never extracts untrusted paths."""
    if source.is_dir():
        result = {}
        for path in source.rglob("*"):
            if path.is_symlink():
                raise ValueError(f"Unexpected symbolic link: {path.relative_to(source)}")
            if path.is_file():
                result[path.relative_to(source).as_posix()] = path.stat().st_mode
        return result
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as archive:
            rows = [(item.orig_filename, item.external_attr >> 16) for item in archive.infolist() if not item.is_dir()]
    else:
        with tarfile.open(source) as archive:
            members = archive.getmembers()
            if any(not (item.isdir() or item.isfile()) for item in members):
                raise ValueError("Bundle must not contain links or special files")
            files = [item for item in members if item.isfile()]
            # Linux tarballs have exactly one top-level bundle directory.
            roots = {relative_path(item.name).parts[0] for item in files}
            if len(roots) != 1 or any(len(relative_path(item.name).parts) < 2 for item in files):
                raise ValueError("Expected one top-level directory in the tarball")
            rows = [(PurePosixPath(item.name).relative_to(next(iter(roots))).as_posix(), item.mode) for item in files]
    result = {}
    for name, mode in rows:
        relative_path(name)
        if name in result or stat.S_ISLNK(mode):
            raise ValueError(f"Duplicate entry or link: {name}")
        result[name] = mode
    return result


def check(source, profile, platform, root=ROOT):
    data = manifest(root)
    spec = data["profiles"][profile]
    files = entries(source)
    allowed = set(data["common_files"].values()) | set(spec["files"].values())
    required = set(allowed)
    extension = ".exe" if platform == "windows" else ""
    for name in spec["required_binaries"] + spec["optional_binaries"]:
        binary = "bin/" + name + extension
        allowed.add(binary)
        if platform == "linux":
            allowed.add(name)
        if name in spec["required_binaries"]:
            required.add(binary)
            if platform == "linux":
                required.add(name)
    if platform == "windows" and "geocoin-node" in spec["required_binaries"]:
        allowed.add("geocoin-node.cmd")
        required.add("geocoin-node.cmd")
    if profile == "user":
        allowed.add("bin/qt.conf")
        required.add("bin/qt.conf")
    if profile == "sdk":
        if platform == "linux":
            allowed.add("lib/libgeo.so")
            required.add("lib/libgeo.so")
            if not any(re.fullmatch(r"lib/libgeo\.so\.[0-9]+", name) for name in files):
                raise ValueError("Required SDK runtime library missing: lib/libgeo.so.<SONAME version>")
        else:
            allowed.update({"lib/geo.lib", "bin/geo.dll"})
            required.update({"lib/geo.lib", "bin/geo.dll"})
    missing = required - files.keys()
    if missing:
        raise ValueError("Required bundle files missing: " + ", ".join(sorted(missing)))
    # Windows directory modes cannot represent POSIX execute bits; archive metadata can.
    validate_posix_modes = platform == "linux" and (os.name != "nt" or not source.is_dir())
    for name, mode in files.items():
        relative_path(name)
        runtime = bool(re.fullmatch(r"lib/lib[^/]+\.so(?:\.[0-9]+)*", name)) if platform == "linux" else bool(re.fullmatch(r"bin/[^/]+\.dll", name, re.I))
        if profile != "sdk" and (name == "bin/geo.dll" or re.fullmatch(r"lib/libgeo\.so(?:\.[0-9]+)*", name)):
            runtime = False
        if profile != "user" and re.match(r"(?:lib/lib|bin/)Qt[56]", name, re.I):
            runtime = False
        plugins = profile == "user" and bool(re.fullmatch(
            r"plugins/(platforms|imageformats|iconengines|styles)/[^/]+\.so" if platform == "linux"
            else r"bin/(platforms|imageformats|iconengines|styles)/[^/]+\.dll", name, re.I))
        notice = bool(re.fullmatch(r"licenses/dependencies/[A-Za-z0-9_.+\-]+\.txt", name))
        if name not in allowed and not runtime and not plugins and not notice:
            raise ValueError(f"Unexpected file in {profile} bundle: {name}")
        if validate_posix_modes and (name in spec["required_binaries"] or name.startswith("bin/geocoin-")) and not mode & 0o111:
            raise ValueError(f"Release binary or launcher is not executable: {name}")
    if platform == "linux" and profile == "user" and not any(n.startswith("plugins/platforms/") for n in files):
        raise ValueError("Wallet bundle is missing Qt platform plugins")
    return len(files)


def create_zip(source: Path, output: Path):
    source = source.resolve()
    if not source.is_dir():
        raise ValueError(f"Zip source directory does not exist: {source}")
    output_resolved = output.resolve()
    if output_resolved.is_relative_to(source):
        raise ValueError("Zip output path must not be inside the source directory")
    files = []
    for path in source.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link: {path.relative_to(source)}")
        if path.is_file():
            rel = path.relative_to(source).as_posix()
            relative_path(rel)
            files.append((rel, path))
    files.sort(key=lambda item: item[0])
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for rel, path in files:
            archive.write(path, arcname=rel)
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("stage", "check", "notices", "zip"))
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--profile", choices=("user", "admin", "sdk"))
    parser.add_argument("--platform", choices=("linux", "windows"))
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--library", type=Path, action="append", default=[])
    parser.add_argument("--dependencies-root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "zip":
            if args.source is None:
                parser.error("zip requires --source")
            count = create_zip(args.source, args.output)
            print(f"Created zip archive {args.output}: {count} files")
            return
        if args.profile is None:
            parser.error(f"{args.command} requires --profile")
        if args.platform is None:
            parser.error(f"{args.command} requires --platform")
        if args.command == "stage":
            if args.build_dir is None:
                parser.error("stage requires --build-dir")
            stage(args.root, args.output, args.build_dir, args.profile, args.platform)
        elif args.command == "notices":
            count = notices(args.output, args.platform, args.library, args.dependencies_root)
            print(f"Included {count} dependency notices")
        else:
            count = check(args.output, args.profile, args.platform, args.root)
            print(f"Validated {args.platform}/{args.profile} bundle: {count} files")
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"release bundle: {error}\n")


if __name__ == "__main__":
    main()
